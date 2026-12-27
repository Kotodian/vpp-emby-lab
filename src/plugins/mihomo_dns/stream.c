/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_dns/stream.h>

/* One exchange per DNS owner. Only the owner touches its pending list and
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
  u32 context, state, cancelled;
  session_handle_t parent, child, half_open;
  f64 deadline, idle_until;
  u8 query[272];
  u32 size, expected, age;
  bool streaming, timed_out;
  u8 *reply;
} exchange_t;

static exchange_t *exchanges;
static u32 app_index;
static vlib_node_registration_t stream_node;

static void
wake (u32 thread)
{
  vlib_node_set_interrupt_pending (vlib_get_main_by_index (thread), stream_node.index);
}

static bool
is_http (void)
{
  return bootstrap.endpoint.transport == BOOT_DOH || bootstrap.endpoint.transport == BOOT_DOH3;
}

static transport_proto_t
protocol (void)
{
  switch (bootstrap.endpoint.transport)
    {
    case BOOT_DOT:
      return TRANSPORT_PROTO_TLS;
    case BOOT_DOQ:
      return TRANSPORT_PROTO_QUIC;
    case BOOT_DOH:
    case BOOT_DOH3:
      return TRANSPORT_PROTO_HTTP;
    default:
      return TRANSPORT_PROTO_TCP;
    }
}

static exchange_t *
find_exchange (u32 context)
{
  u32 owner = context & 0xffff;
  if (owner >= vec_len (exchanges) || exchanges[owner].context != context)
    return 0;
  return &exchanges[owner];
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

void
dns_stream_init (u32 app)
{
  app_index = app;
  if (exchanges)
    return;
  vec_validate_aligned (exchanges, vlib_num_workers (), CLIB_CACHE_LINE_BYTES);
  exchange_t *x;
  vec_foreach (x, exchanges)
    x->parent = x->child = SESSION_INVALID_HANDLE;
}

/* Under the configuration barrier. Invalidate in-flight dial callbacks. */
void
bootstrap_stream_reset (u32 thread)
{
  exchange_t *x = &exchanges[thread];
  /* Only inspect a pending dial under the worker barrier. A transport
     may already have migrated or scheduled its own cleanup. */
  if (x->state == CONNECTING && x->half_open != SESSION_INVALID_HANDLE)
    {
      session_t *ho = session_get_from_handle_if_valid (x->half_open);
      if (ho && (ho->flags & SESSION_F_HALF_OPEN) && ho->opaque == x->context &&
	  ho->session_state == SESSION_STATE_CONNECTING)
	session_cleanup_half_open (x->half_open);
    }
  close_connection (x);
  vec_free (x->reply);
  *x = (exchange_t){ .context = ((x->context + 65536) & 0xffff0000) | thread,
		     .parent = SESSION_INVALID_HANDLE,
		     .child = SESSION_INVALID_HANDLE,
		     .half_open = SESSION_INVALID_HANDLE };
}

void
bootstrap_stream_queue (bootstrap_worker_t *worker, bootstrap_entry_t *entry)
{
  u32 thread = worker - bootstrap.workers;
  exchange_t *x = &exchanges[thread];
  u16 index = entry - worker->entries + 1;
  entry->stream = true;
  entry->prev = x->tail;
  if (x->tail)
    worker->entries[x->tail - 1].next = index;
  else
    {
      x->head = index;
      wake (thread);
    }
  x->tail = index;
}

void
bootstrap_stream_remove (bootstrap_worker_t *worker, bootstrap_entry_t *entry)
{
  exchange_t *x = &exchanges[worker - bootstrap.workers];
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
	      wake (parent == SESSION_INVALID_HANDLE ? transport_cl_thread () :
						       session_thread_from_handle (parent));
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
      vec_reset_length (x->reply);
      close_connection (x);
    }
  else
    {
      drop (x->child, false);
      x->child = SESSION_INVALID_HANDLE;
      x->idle_until = vlib_time_now (vlib_get_main ()) + 30;
      wake (vlib_get_thread_index ());
    }
  clib_atomic_store_rel_n (&x->state, DONE);
  wake (x - exchanges);
}

static void
start_request (exchange_t *x)
{
  if (clib_atomic_load_acq_n (&x->cancelled) || x->deadline <= vlib_time_now (vlib_get_main ()))
    goto fail;
  session_handle_t handle = x->parent;
  if (is_http () || protocol () == TRANSPORT_PROTO_QUIC)
    {
      vnet_connect_args_t a = { .app_index = app_index, .api_context = x->context };
      a.sep_ext.parent_handle = handle;
      a.sep_ext.transport_proto = protocol ();
      if (vnet_connect_stream (&a))
	goto fail;
      handle = x->child = a.sh;
    }
  session_t *s = session_get_from_handle (handle);
  if (is_http ())
    {
      if (dns_doh_send (s, x->query, x->size))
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
  if (protocol () == TRANSPORT_PROTO_QUIC)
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
  exchange_t *x = find_exchange (context);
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
  if (is_http () && !dns_doh_version (s))
    finish (x, false);
  else
    start_request (x);
  return 0;
}

static void
dial (exchange_t *x)
{
  vnet_connect_args_t a = { .app_index = app_index,
			    .api_context = x->context,
			    .sep_ext = SESSION_ENDPOINT_CFG_NULL };
  a.sep.is_ip4 = 1;
  a.sep.ip.ip4 = bootstrap.server;
  a.sep.port = clib_host_to_net_u16 (bootstrap.endpoint.port);
  a.sep.transport_proto = protocol ();
  transport_endpt_ext_cfg_t *ext;
  if (protocol () != TRANSPORT_PROTO_TCP)
    {
      a.sep_ext.flags = SESSION_ENDPT_CFG_F_SECURE;
      ext = session_endpoint_add_ext_cfg (&a.sep_ext, TRANSPORT_ENDPT_EXT_CFG_CRYPTO,
					  sizeof (transport_endpt_crypto_cfg_t));
      transport_endpt_crypto_cfg_t *c = &ext->crypto;
      c->crypto_engine =
	bootstrap.endpoint.transport == BOOT_DOQ || bootstrap.endpoint.transport == BOOT_DOH3 ?
	  CRYPTO_ENGINE_PICOTLS :
	  CRYPTO_ENGINE_OPENSSL;
      c->tls_profile_index = ~0;
      c->verify_cfg = TLS_VERIFY_F_PEER | TLS_VERIFY_F_HOSTNAME | TLS_VERIFY_F_HOSTNAME_STRICT;
      clib_memcpy (c->hostname, bootstrap.endpoint.hostname, sizeof (bootstrap.endpoint.hostname));
      static const u8 alpn[] = {
	[BOOT_DOT] = TLS_ALPN_PROTO_DNS_OVER_TLS,
	[BOOT_DOH] = TLS_ALPN_PROTO_HTTP_2,
	[BOOT_DOQ] = TLS_ALPN_PROTO_DOQ,
	[BOOT_DOH3] = TLS_ALPN_PROTO_HTTP_3,
      };
      c->alpn_protos[0] = alpn[bootstrap.endpoint.transport];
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
      if (is_http ())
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
  if (n > x->expected - vec_len (x->reply))
    return -1;
  if (n)
    {
      u8 *data;
      vec_add2 (x->reply, data, n);
      svm_fifo_dequeue (rx, n, data);
    }
  if (x->streaming)
    return eof ? (vec_len (x->reply) >= 12 ? 1 : -1) : 0;
  if (vec_len (x->reply) != x->expected)
    return eof ? -1 : 0;
  return protocol () != TRANSPORT_PROTO_QUIC || eof;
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
    wake (transport_cl_thread ());
}

int
dns_stream_rx (session_t *s)
{
  exchange_t *x = find_exchange (s->opaque);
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
  exchange_t *x = find_exchange (s->opaque);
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
  wake (parent == SESSION_INVALID_HANDLE ? transport_cl_thread () :
					   session_thread_from_handle (parent));
}

/* Complete on the cache owner and publish the next live query. */
static void
run_owner (exchange_t *x, vlib_main_t *vm)
{
  bootstrap_worker_t *w = &bootstrap.workers[vm->thread_index];
  u32 state = clib_atomic_load_acq_n (&x->state);
  if (state == DONE)
    {
      if (!clib_atomic_load_acq_n (&x->cancelled) && x->head)
	{
	  u16 head = x->head;
	  bootstrap_entry_t *entry = pool_elt_at_index (w->entries, head - 1);
	  if (x->timed_out || entry->deadline <= vlib_time_now (vm))
	    bootstrap_expire_entry (w, entry);
	  else if (vec_len (x->reply) >= 12)
	    {
	      u16 id;
	      clib_memcpy (&id, x->reply, sizeof (id));
	      u16 expected = is_http () || protocol () == TRANSPORT_PROTO_QUIC ? 0 : entry->id;
	      if (id == expected)
		{
		  clib_memcpy (x->reply, &entry->id, sizeof (id));
		  bootstrap_receive (vm, w, entry->source, x->reply, vec_len (x->reply), true,
				     x->age);
		}
	      else
		w->invalid++;
	    }
	  if (x->head == head)
	    bootstrap_complete (vm, w, entry, (ip4_address_t){}, 0);
	}
      vec_free (x->reply);
      clib_atomic_store_rel_n (&x->state, IDLE);
    }
  else if (state != IDLE)
    return;
  if (!x->head)
    return;
  bootstrap_entry_t *entry = pool_elt_at_index (w->entries, x->head - 1);
  x->timed_out = false;
  x->deadline = entry->deadline;
  x->size = bootstrap_query (entry, x->query);
  if (is_http () || protocol () == TRANSPORT_PROTO_QUIC)
    x->query[0] = x->query[1] = 0;
  clib_atomic_store_rel_n (&x->cancelled, 0);
  publish_request (x);
}

VLIB_NODE_FN (stream_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  f64 now = vlib_time_now (vm), next = CLIB_F64_MAX;
  u32 thread = vm->thread_index;
  exchange_t *x;
  vec_foreach (x, exchanges)
    {
      if (x - exchanges == thread)
	run_owner (x, vm);
      u32 state = clib_atomic_load_acq_n (&x->state);
      session_handle_t parent = clib_atomic_load_acq_n (&x->parent);
      if (parent == SESSION_INVALID_HANDLE)
	{
	  if (state == REQUEST && thread == transport_cl_thread () &&
	      clib_atomic_bool_cmp_and_swap (&x->state, REQUEST, CONNECTING))
	    {
	      /* A previous connection may have completed while we were descheduled. */
	      parent = clib_atomic_load_acq_n (&x->parent);
	      if (parent != SESSION_INVALID_HANDLE)
		{
		  publish_request (x);
		  continue;
		}
	      if (clib_atomic_load_acq_n (&x->cancelled) || now >= x->deadline)
		finish (x, false);
	      else
		dial (x);
	    }
	  continue;
	}
      if (session_thread_from_handle (parent) != thread)
	continue;
      if (state == REQUEST)
	{
	  if (clib_atomic_bool_cmp_and_swap (&x->state, REQUEST, CONNECTING))
	    start_request (x);
	}
      else if (state == RECEIVING && clib_atomic_load_acq_n (&x->cancelled))
	finish (x, false);
      else if (state == IDLE || state == DONE)
	{
	  if (x->idle_until <= now)
	    {
	      close_connection (x);
	      wake_after_close (x);
	    }
	  else
	    next = clib_min (next, x->idle_until);
	}
    }
  if (next != CLIB_F64_MAX)
    vlib_node_schedule (vm, node->node_index, next - now);
  return 0;
}

VLIB_REGISTER_NODE (stream_node, static) = {
  .name = "mihomo-dns-stream",
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};
