/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_dns/stream.h>
#include <dns/dns_packet.h>
#include <vppinfra/interrupt.h>

/* One exchange per DNS owner and upstream. Only the owner touches its pending list and
   cache. Session callbacks run on the connection's worker, which may differ
   from both the DNS owner and the Session connect thread. */
typedef enum
{
  IDLE,
  REQUEST,
  CONNECTING,
  RECEIVING,
  DONE,
} exchange_state_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u16 head, tail; /* Pool indices plus one, zero terminates the list. */
  u32 slot, state, cancelled;
  u16 owner;
  u8 resolver_id, upstream;
  transport_proto_t protocol;
  session_handle_t parent, child, half_open;
  f64 deadline, idle_until;
  u8 query[272];
  u32 size, expected, age;
  bool streaming, timed_out, multiplexed;
  u32 reply_head, reply_tail, received;
} exchange_t;

STATIC_ASSERT (STRUCT_OFFSET_OF (exchange_t, query) <= CLIB_CACHE_LINE_BYTES,
	       "exchange control fields must fit in the first cache line");
STATIC_ASSERT (__alignof__ (exchange_t) == CLIB_CACHE_LINE_BYTES, "exchange pool alignment");

typedef struct
{
  void *pending;
  u8 *linear;
  int cursor;
} stream_runtime_t;

typedef struct
{
  uword *idle;
} idle_runtime_t;

STATIC_ASSERT (sizeof (stream_runtime_t) <= VLIB_NODE_RUNTIME_DATA_SIZE, "stream runtime");
STATIC_ASSERT (sizeof (idle_runtime_t) <= VLIB_NODE_RUNTIME_DATA_SIZE, "idle runtime");

/* Only the configuration barrier can move the pool. Session callbacks,
   runtime bitmaps and owner queues retain logical slots, never pool pointers. */
static u32 *exchange_by_slot;
static exchange_t *exchanges;
static u32 app_index;
static vlib_node_registration_t stream_node, idle_node;

static void
wake (exchange_t *x, u32 thread)
{
  vlib_main_t *vm = vlib_get_main_by_index (thread);
  stream_runtime_t *rt = vlib_node_get_runtime_data (vm, stream_node.index);
  void *pending = rt->pending;
  if (thread == vlib_get_thread_index ())
    clib_interrupt_set (pending, x->slot);
  else
    {
      clib_atomic_fence_rel ();
      clib_interrupt_set_atomic (pending, x->slot);
      clib_atomic_fence_rel ();
    }
  vlib_node_set_interrupt_pending (vm, stream_node.index);
}

static u32
transport_thread (session_handle_t parent)
{
  return parent == SESSION_INVALID_HANDLE ? transport_cl_thread () :
					    session_thread_from_handle (parent);
}

static transport_proto_t
protocol (dns_transport_t mode)
{
  static const transport_proto_t protocols[] = {
    [DNS_UPSTREAM_UDP] = TRANSPORT_PROTO_TCP, /* Truncated response */
    [DNS_UPSTREAM_TCP] = TRANSPORT_PROTO_TCP,	[DNS_UPSTREAM_DOT] = TRANSPORT_PROTO_TLS,
    [DNS_UPSTREAM_DOQ] = TRANSPORT_PROTO_QUIC,	[DNS_UPSTREAM_DOH] = TRANSPORT_PROTO_HTTP,
    [DNS_UPSTREAM_DOH3] = TRANSPORT_PROTO_HTTP,
  };
  return protocols[mode];
}

static inline exchange_t *
slot_exchange (u32 slot)
{
  if (slot >= vec_len (exchange_by_slot) || exchange_by_slot[slot] == ~0u)
    return 0;
  return pool_elt_at_index (exchanges, exchange_by_slot[slot]);
}

static void
drop (session_handle_t handle, bool abort_stream)
{
  if (handle == SESSION_INVALID_HANDLE)
    return;
  session_t *s = session_get_from_handle_if_valid (handle);
  if (!s)
    return;
  s->opaque = ~0;
  if (abort_stream && (s->flags & SESSION_F_STREAM) && s->session_state == SESSION_STATE_READY)
    {
      session_reset (s);
      return;
    }
  vnet_disconnect_args_t args = { .app_index = app_index, .handle = handle };
  vnet_disconnect_session (&args);
}

static void
close_connection (exchange_t *x)
{
  drop (x->child, true);
  x->child = SESSION_INVALID_HANDLE;
  drop (x->parent, false);
  clib_atomic_store_rel_n (&x->parent, SESSION_INVALID_HANDLE);
}

/* The Session callback publishes only VLIB buffer indices to the owner.
   After DONE, either the owner or barrier teardown consumes the chain. */
static void
free_reply (exchange_t *x)
{
  if (x->reply_head != ~0u)
    vlib_buffer_free_one (vlib_get_main (), x->reply_head);
  x->reply_head = x->reply_tail = ~0u;
  x->received = 0;
}

static void
reset_exchange (exchange_t *x)
{
  /* Only inspect a pending dial under the worker barrier. A transport
     may already have migrated or scheduled its own cleanup. */
  if (x->state == CONNECTING && x->half_open != SESSION_INVALID_HANDLE)
    {
      session_t *ho = session_get_from_handle_if_valid (x->half_open);
      if (ho &&
	  ho->app_wrk_index ==
	    application_get_default_worker (application_get (app_index))->wrk_index &&
	  (ho->flags & SESSION_F_HALF_OPEN) && ho->opaque == x->slot &&
	  ho->session_state == SESSION_STATE_CONNECTING)
	session_cleanup_half_open (x->half_open);
    }
  close_connection (x);
  free_reply (x);
}

static void
configure_runtime (u32 slots)
{
  for (u32 i = 0; i < vlib_get_n_threads (); i++)
    {
      vlib_main_t *vm = vlib_get_main_by_index (i);
      stream_runtime_t *rt = vlib_node_get_runtime_data (vm, stream_node.index);
      idle_runtime_t *idle = vlib_node_get_runtime_data (vm, idle_node.index);
      if (vlib_node_is_scheduled (vm, idle_node.index))
	vlib_node_set_interrupt_pending (vm, idle_node.index);
      clib_interrupt_free (&rt->pending);
      vec_free (rt->linear);
      clib_bitmap_free (idle->idle);
      if (slots && (!vlib_num_workers () || i))
	{
	  clib_interrupt_init (&rt->pending, slots);
	  rt->cursor = -1;
	  clib_bitmap_alloc (idle->idle, slots);
	}
    }
}

/* Only changed resolvers retire sessions. Stable slots allow a delayed
   interrupt to find either the new idle exchange or an empty slot. */
void
dns_stream_configure (u32 app, u32 owners, dns_resolver_t *resolvers, u8 changed)
{
  ASSERT (!vlib_get_thread_index () &&
	  (!vlib_num_workers () || vlib_worker_thread_barrier_held ()));
  uword *cancelled = 0;
  u32 slots = owners * DNS_MAX_PEERS;
  u32 slot;
  vec_foreach_index (slot, exchange_by_slot)
    {
      exchange_t *x = slot_exchange (slot);
      if (!x || !(changed & (1 << x->resolver_id)))
	continue;
      if (x->parent != SESSION_INVALID_HANDLE)
	{
	  vlib_main_t *vm = vlib_get_main_by_index (session_thread_from_handle (x->parent));
	  idle_runtime_t *rt = vlib_node_get_runtime_data (vm, idle_node.index);
	  if (clib_bitmap_get_no_check (rt->idle, slot))
	    {
	      clib_bitmap_set_no_check (rt->idle, slot, 0);
	      vlib_node_set_interrupt_pending (vm, idle_node.index);
	    }
	}
      if (x->state == CONNECTING)
	cancelled = clib_bitmap_set (cancelled, slot, 1);
      exchange_by_slot[slot] = ~0u;
      reset_exchange (x);
      pool_put (exchanges, x);
    }
  if (cancelled)
    {
      app_worker_t *worker = application_get_default_worker (application_get (app_index));
      app_worker_invalidate_connects (worker, cancelled);
      clib_bitmap_free (cancelled);
    }
  if (slots != vec_len (exchange_by_slot))
    {
      ASSERT (pool_elts (exchanges) == 0);
      pool_free (exchanges);
      vec_free (exchange_by_slot);
      configure_runtime (slots);
      if (slots)
	vec_validate_init_empty (exchange_by_slot, slots - 1, ~0u);
    }
  app_index = app;
  for (u32 i = 0; i < owners; i++)
    {
      u32 thread = dns_owner_thread (i);
      u32 base = i * DNS_MAX_PEERS;
      mihomo_dns_main.workers[thread].stream_base = base;
      u32 id;
      foreach_set_bit_index (id, changed)
	{
	  dns_endpoint_t *eps = resolvers[id].endpoints;
	  for (u32 j = 0; j < vec_len (eps); j++)
	    {
	      slot = base + dns_peer_index (id, j);
	      exchange_t *x;
	      pool_get_aligned (exchanges, x, CLIB_CACHE_LINE_BYTES);
	      *x = (exchange_t){
		.slot = slot,
		.owner = thread,
		.resolver_id = id,
		.upstream = j,
		.protocol = protocol (eps[j].transport),
		.parent = SESSION_INVALID_HANDLE,
		.child = SESSION_INVALID_HANDLE,
		.half_open = SESSION_INVALID_HANDLE,
		.reply_head = ~0u,
		.reply_tail = ~0u,
	      };
	      exchange_by_slot[slot] = x - exchanges;
	    }
	}
    }
}

static exchange_t *
entry_exchange (dns_worker_t *worker, dns_entry_t *entry)
{
  return slot_exchange (worker->stream_base + dns_peer_index (entry->resolver_id, entry->upstream));
}

static const dns_endpoint_t *
endpoint (exchange_t *x)
{
  return &mihomo_dns_main.resolvers[x->resolver_id].endpoints[x->upstream];
}

void
dns_stream_queue (dns_worker_t *worker, dns_entry_t *entry)
{
  exchange_t *x = entry_exchange (worker, entry);
  u16 index = entry - worker->entries + 1;
  entry->stream = true;
  entry->prev = x->tail;
  if (x->tail)
    worker->entries[x->tail - 1].next = index;
  else
    {
      x->head = index;
      wake (x, x->owner);
    }
  x->tail = index;
}

void
dns_stream_remove (dns_worker_t *worker, dns_entry_t *entry)
{
  exchange_t *x = entry_exchange (worker, entry);
  if (entry->prev)
    worker->entries[entry->prev - 1].next = entry->next;
  else
    {
      x->head = entry->next;
      u32 state = clib_atomic_load_acq_n (&x->state);
      if (state != IDLE)
	{
	  clib_atomic_store_rel_n (&x->cancelled, 1);
	  if (state != DONE)
	    {
	      session_handle_t parent = clib_atomic_load_acq_n (&x->parent);
	      wake (x, transport_thread (parent));
	    }
	}
    }
  if (entry->next)
    worker->entries[entry->next - 1].prev = entry->prev;
  else
    x->tail = entry->prev;
}

/* Transfer the complete message or a failure back to the DNS worker. */
static void
finish (exchange_t *x, bool success)
{
  if (!success)
    {
      free_reply (x);
      close_connection (x);
    }
  else
    {
      drop (x->child, false);
      x->child = SESSION_INVALID_HANDLE;
      if (x->parent != SESSION_INVALID_HANDLE)
	{
	  vlib_main_t *vm = vlib_get_main ();
	  x->idle_until = vlib_time_now (vm) + 30;
	  idle_runtime_t *rt = vlib_node_get_runtime_data (vm, idle_node.index);
	  clib_bitmap_set_no_check (rt->idle, x->slot, 1);
	  if (!vlib_node_is_scheduled (vm, idle_node.index))
	    vlib_node_schedule (vm, idle_node.index, 30);
	}
    }
  clib_atomic_store_rel_n (&x->state, DONE);
  wake (x, x->owner);
}

static void
start_request (exchange_t *x)
{
  if (clib_atomic_load_acq_n (&x->cancelled) || x->deadline <= vlib_time_now (vlib_get_main ()))
    goto fail;
  session_handle_t handle = x->parent;
  if (x->multiplexed)
    {
      vnet_connect_args_t a = { .app_index = app_index, .api_context = x->slot };
      a.sep_ext.parent_handle = handle;
      a.sep_ext.transport_proto = x->protocol;
      if (vnet_connect_stream (&a))
	goto fail;
      handle = x->child = a.sh;
    }
  session_t *s = session_get_from_handle (handle);
  if (x->protocol == TRANSPORT_PROTO_HTTP)
    {
      if (dns_doh_send (s, endpoint (x), x->query, x->size))
	goto fail;
    }
  else
    {
      u16 length = clib_host_to_net_u16 (x->size);
      svm_fifo_seg_t segs[] = { { (u8 *) &length, 2 }, { x->query, x->size } };
      if (svm_fifo_enqueue_segments (s->tx_fifo, segs, 2, 0) != x->size + 2)
	goto fail;
    }
  x->expected = x->age = 0;
  x->streaming = false;
  clib_atomic_store_rel_n (&x->state, RECEIVING);
  if (svm_fifo_set_event (s->tx_fifo) && session_program_tx_io_evt (s->handle, SESSION_IO_EVT_TX))
    goto fail;
  if (x->protocol == TRANSPORT_PROTO_QUIC)
    {
      vnet_shutdown_args_t args = { .app_index = app_index, .handle = handle };
      if (vnet_shutdown_session (&args))
	goto fail;
    }
  return;
fail:
  finish (x, false);
}

int
dns_stream_connected (u32 app_worker, u32 context, session_t *s, session_error_t error)
{
  exchange_t *x = slot_exchange (context);
  if (!x || clib_atomic_load_acq_n (&x->state) != CONNECTING)
    return -1;
  if (error || !s)
    {
      x->timed_out = error == SESSION_E_TIMEDOUT;
      finish (x, false);
      return 0;
    }
  s->opaque = context;
  clib_atomic_store_rel_n (&x->parent, session_handle (s));
  x->multiplexed = x->protocol == TRANSPORT_PROTO_QUIC;
  if (x->protocol == TRANSPORT_PROTO_HTTP &&
      !dns_doh_version (s, endpoint (x)->transport, &x->multiplexed))
    finish (x, false);
  else
    start_request (x);
  return 0;
}

static void
dial (exchange_t *x)
{
  const dns_endpoint_t *ep = endpoint (x);
  vnet_connect_args_t a = { .app_index = app_index,
			    .api_context = x->slot,
			    .sep_ext = SESSION_ENDPOINT_CFG_NULL };
  a.sep.is_ip4 = 1;
  a.sep.ip.ip4 = ep->server;
  a.sep.port = clib_host_to_net_u16 (ep->port);
  a.sep.transport_proto = x->protocol;
  transport_endpt_ext_cfg_t *ext;
  if (x->protocol != TRANSPORT_PROTO_TCP)
    {
      a.sep_ext.flags = SESSION_ENDPT_CFG_F_SECURE;
      ext = session_endpoint_add_ext_cfg (&a.sep_ext, TRANSPORT_ENDPT_EXT_CFG_CRYPTO,
					  sizeof (transport_endpt_crypto_cfg_t));
      transport_endpt_crypto_cfg_t *c = &ext->crypto;
      c->crypto_engine = ep->transport == DNS_UPSTREAM_DOQ || ep->transport == DNS_UPSTREAM_DOH3 ?
			   CRYPTO_ENGINE_PICOTLS :
			   CRYPTO_ENGINE_OPENSSL;
      c->tls_profile_index = ~0;
      c->verify_cfg = TLS_VERIFY_F_PEER | TLS_VERIFY_F_HOSTNAME | TLS_VERIFY_F_HOSTNAME_STRICT;
      clib_memcpy (c->hostname, ep->hostname, sizeof (ep->hostname));
      static const u8 alpn[] = {
	[DNS_UPSTREAM_DOT] = TLS_ALPN_PROTO_DNS_OVER_TLS,
	[DNS_UPSTREAM_DOH] = TLS_ALPN_PROTO_HTTP_2,
	[DNS_UPSTREAM_DOQ] = TLS_ALPN_PROTO_DOQ,
	[DNS_UPSTREAM_DOH3] = TLS_ALPN_PROTO_HTTP_3,
      };
      c->alpn_protos[0] = alpn[ep->transport];
      if (ep->transport == DNS_UPSTREAM_DOH)
	c->alpn_protos[1] = TLS_ALPN_PROTO_HTTP_1_1;
    }
  if (ep->table_id || ep->group[0])
    {
      u32 outbound = 0;
      if (mihomo_dns_main.route (ep->table_id, ep->group, ep->server, ep->port, ep->hostname,
				 &outbound))
	{
	  session_endpoint_free_ext_cfgs (&a.sep_ext);
	  finish (x, false);
	  return;
	}
      if (outbound)
	{
	  u32 proto = mihomo_dns_main.stream_proto ();
	  ext = session_endpoint_add_ext_cfg (&a.sep_ext, TRANSPORT_ENDPT_EXT_CFG_STREAM,
					      sizeof (transport_endpt_stream_cfg_t));
	  ext->stream.protocol = proto;
	  ext->stream.context = outbound;
	  if (x->protocol == TRANSPORT_PROTO_TCP)
	    a.sep.transport_proto = proto;
	}
    }
  ext = session_endpoint_add_ext_cfg (&a.sep_ext, TRANSPORT_ENDPT_EXT_CFG_CONNECT_DEADLINE,
				      sizeof (u32));
  ext->opaque = (u32) (u64) (x->deadline * 1000);
  int rv = vnet_connect (&a);
  x->half_open = rv ? SESSION_INVALID_HANDLE : a.sh;
  session_endpoint_free_ext_cfgs (&a.sep_ext);
  if (rv)
    finish (x, false);
}

static int
read_reply (exchange_t *x, svm_fifo_t *rx, bool eof)
{
  if (!x->expected)
    {
      if (x->protocol == TRANSPORT_PROTO_HTTP)
	{
	  if (dns_doh_headers (rx, &x->expected, &x->streaming, &x->age))
	    return -1;
	}
      else
	{
	  if (svm_fifo_max_dequeue_cons (rx) < 2)
	    return eof ? -1 : 0;
	  u16 length;
	  svm_fifo_dequeue (rx, 2, (u8 *) &length);
	  x->expected = clib_net_to_host_u16 (length);
	  if (x->expected < 12)
	    return -1;
	}
    }
  u32 n = svm_fifo_max_dequeue_cons (rx);
  if (n > x->expected - x->received)
    return -1;
  vlib_main_t *vm = vlib_get_main ();
  while (n)
    {
      vlib_buffer_t *tail;
      if (x->reply_head == ~0u)
	{
	  u32 bi;
	  if (!vlib_buffer_alloc (vm, &bi, 1))
	    return -1;
	  x->reply_head = x->reply_tail = bi;
	  tail = vlib_get_buffer (vm, bi);
	  vlib_buffer_chain_init (tail);
	}
      else
	tail = vlib_get_buffer (vm, x->reply_tail);
      if (!vlib_buffer_space_left_at_end (vm, tail))
	{
	  u32 bi;
	  if (!vlib_buffer_alloc (vm, &bi, 1))
	    return -1;
	  tail = vlib_buffer_chain_buffer (vm, tail, bi);
	  x->reply_tail = bi;
	}
      u32 take = clib_min (n, vlib_buffer_space_left_at_end (vm, tail));
      if (svm_fifo_dequeue (rx, take, vlib_buffer_get_tail (tail)) != take)
	return -1;
      vlib_buffer_chain_increase_length (vlib_get_buffer (vm, x->reply_head), tail, take);
      x->received += take;
      n -= take;
    }
  if (x->streaming)
    return eof ? (x->received >= 12 ? 1 : -1) : 0;
  if (x->received != x->expected)
    return eof ? -1 : 0;
  return x->protocol != TRANSPORT_PROTO_QUIC || eof;
}

static void
receive (exchange_t *x, session_t *s, bool eof)
{
  u32 before = svm_fifo_max_dequeue_cons (s->rx_fifo);
  int rv = read_reply (x, s->rx_fifo, eof);
  u32 consumed = before - svm_fifo_max_dequeue_cons (s->rx_fifo);
  if (consumed && svm_fifo_needs_deq_ntf (s->rx_fifo, consumed))
    {
      svm_fifo_clear_deq_ntf (s->rx_fifo);
      session_program_transport_io_evt (s->handle, SESSION_IO_EVT_RX);
    }
  if (rv)
    finish (x, rv > 0);
}

/* Pair with publication of REQUEST. A request racing an idle close must
   reach either the old connection worker or the Session connect thread. */
static void
wake_after_close (exchange_t *x)
{
  CLIB_MEMORY_BARRIER ();
  if (clib_atomic_load_acq_n (&x->state) == REQUEST)
    wake (x, transport_cl_thread ());
}

int
dns_stream_rx (session_t *s)
{
  exchange_t *x = slot_exchange (s->opaque);
  if (!x || !svm_fifo_max_dequeue_cons (s->rx_fifo))
    return 0;
  if (clib_atomic_load_acq_n (&x->state) == RECEIVING)
    {
      if (s->handle == (x->child == SESSION_INVALID_HANDLE ? x->parent : x->child))
	receive (x, s, false);
    }
  else if (s->handle == x->parent)
    {
      /* Never carry unsolicited bytes over to the next query. */
      close_connection (x);
      wake_after_close (x);
    }
  return 0;
}

static void
closed (session_t *s, bool reset, bool cleanup)
{
  exchange_t *x = slot_exchange (s->opaque);
  if (!x)
    return;
  bool parent = s->handle == x->parent;
  if (!parent && s->handle != x->child)
    return;
  bool receiving = clib_atomic_load_acq_n (&x->state) == RECEIVING;
  bool read_eof = receiving && !reset && (!parent || x->child == SESSION_INVALID_HANDLE);
  if (parent)
    clib_atomic_store_rel_n (&x->parent, SESSION_INVALID_HANDLE);
  else
    x->child = SESSION_INVALID_HANDLE;
  if (read_eof)
    receive (x, s, true);
  else if (receiving)
    finish (x, false);
  else if (parent)
    wake_after_close (x);
  if (!cleanup)
    drop (s->handle, false);
}

void
dns_stream_close (session_t *s)
{
  closed (s, false, false);
}

void
dns_stream_reset (session_t *s)
{
  closed (s, true, false);
}

void
dns_stream_cleanup (session_t *s, session_cleanup_ntf_t ntf)
{
  if (ntf != SESSION_CLEANUP_TRANSPORT)
    closed (s, true, true);
}

static void
publish_request (exchange_t *x)
{
  clib_atomic_store_rel_n (&x->state, REQUEST);
  CLIB_MEMORY_BARRIER ();
  session_handle_t parent = clib_atomic_load_acq_n (&x->parent);
  wake (x, transport_thread (parent));
}

/* Complete on the cache owner and publish the next live query. */
static void
run_owner (exchange_t *x, vlib_main_t *vm)
{
  dns_worker_t *w = &mihomo_dns_main.workers[vm->thread_index];
  u32 state = clib_atomic_load_acq_n (&x->state);
  if (state == DONE)
    {
      if (!clib_atomic_load_acq_n (&x->cancelled) && x->head)
	{
	  u16 head = x->head;
	  dns_entry_t *entry = pool_elt_at_index (w->entries, head - 1);
	  if (x->timed_out || entry->deadline <= vlib_time_now (vm))
	    dns_expire_entry (w, entry);
	  else if (x->received)
	    {
	      vlib_buffer_t *first = vlib_get_buffer (vm, x->reply_head);
	      u8 *msg = vlib_buffer_get_current (first);
	      if (first->flags & VLIB_BUFFER_NEXT_PRESENT)
		{
		  /* Only this owner reads the assembled message. dns_receive
		     consumes it synchronously before the next exchange. */
		  stream_runtime_t *rt = vlib_node_get_runtime_data (vm, stream_node.index);
		  vec_validate_aligned (rt->linear, x->received - 1, CLIB_CACHE_LINE_BYTES);
		  msg = rt->linear;
		  vlib_buffer_contents (vm, x->reply_head, msg);
		}
	      dns_receive (vm, w, entry->source, msg, x->received, entry, 0, x->age);
	    }
	  if (x->head == head)
	    dns_complete (vm, w, entry, (ip4_address_t){}, 0, DNS_RCODE_SERVER_FAILURE, true);
	}
      free_reply (x);
      clib_atomic_store_rel_n (&x->state, IDLE);
    }
  else if (state != IDLE)
    return;
  if (!x->head)
    return;
  dns_entry_t *entry = pool_elt_at_index (w->entries, x->head - 1);
  x->timed_out = false;
  x->deadline = entry->deadline;
  x->size = dns_query (w, entry, x->query);
  clib_atomic_store_rel_n (&x->cancelled, 0);
  publish_request (x);
}

static void
dispatch_exchange (vlib_main_t *vm, exchange_t *x)
{
  u32 state = clib_atomic_load_acq_n (&x->state);
  if (state == IDLE || state == DONE)
    {
      if (x->owner == vm->thread_index)
	run_owner (x, vm);
      return;
    }
  session_handle_t parent = clib_atomic_load_acq_n (&x->parent);
  if (transport_thread (parent) != vm->thread_index)
    return;
  if (state == RECEIVING && parent != SESSION_INVALID_HANDLE &&
      clib_atomic_load_acq_n (&x->cancelled))
    {
      finish (x, false);
      return;
    }
  if (state != REQUEST || !clib_atomic_bool_cmp_and_swap (&x->state, REQUEST, CONNECTING))
    return;
  /* A close can redirect an outstanding command to the CL thread. */
  if (parent != clib_atomic_load_acq_n (&x->parent))
    publish_request (x);
  else if (clib_atomic_load_acq_n (&x->cancelled) || x->deadline <= vlib_time_now (vm))
    finish (x, false);
  else if (parent == SESSION_INVALID_HANDLE)
    dial (x);
  else
    start_request (x);
}

VLIB_NODE_FN (stream_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  stream_runtime_t *w = (void *) node->runtime_data;
  if (!w->pending)
    return 0;
  int start = w->cursor, index = start;
  u32 processed = 0;
  while (processed < VLIB_FRAME_SIZE &&
	 (index = clib_interrupt_get_next_and_clear (w->pending, index)) != -1)
    {
      exchange_t *x = slot_exchange (index);
      if (x)
	dispatch_exchange (vm, x);
      processed++;
    }
  w->cursor = index;
  if (index >= 0 || start >= 0)
    vlib_node_set_interrupt_pending (vm, node->node_index);
  return processed;
}

/* Only the connection worker inspects idle sessions. Keep the old wakeup
   when a successful exchange extends the idle deadline. */
VLIB_NODE_FN (idle_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  idle_runtime_t *w = (void *) node->runtime_data;
  f64 now = vlib_time_now (vm), next = CLIB_F64_MAX;
  u32 i, processed = 0;
  clib_bitmap_foreach (i, w->idle)
    {
      exchange_t *x = slot_exchange (i);
      clib_bitmap_set_no_check (w->idle, i, 0);
      if (!x)
	continue;
      session_handle_t parent = clib_atomic_load_acq_n (&x->parent);
      if (parent == SESSION_INVALID_HANDLE ||
	  session_thread_from_handle (parent) != vm->thread_index)
	continue;
      u32 state = clib_atomic_load_acq_n (&x->state);
      if (state != IDLE && state != DONE)
	continue;
      if (x->idle_until > now)
	{
	  clib_bitmap_set_no_check (w->idle, i, 1);
	  next = clib_min (next, x->idle_until);
	  continue;
	}
      close_connection (x);
      wake_after_close (x);
      processed++;
    }
  if (next != CLIB_F64_MAX)
    /* The wheel advances at the loop boundary, before this node runs.
       Coalesce sub-millisecond drift on a 30 s idle close. */
    vlib_node_schedule (vm, node->node_index, next - now + .001);
  return processed;
}

VLIB_REGISTER_NODE (idle_node, static) = {
  .name = "mihomo-dns-idle",
  .runtime_data_bytes = sizeof (idle_runtime_t),
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};

VLIB_REGISTER_NODE (stream_node, static) = {
  .name = "mihomo-dns-stream",
  .runtime_data_bytes = sizeof (stream_runtime_t),
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};
