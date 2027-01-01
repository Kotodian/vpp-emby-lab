/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo/proxy/io.h>
#include <mihomo/flow/session.h>
#include <vnet/sfdp/timer/timer.h>
#include <mihomo/proxy/sniff/sniff.h>
#include <vnet/tcp/tcp.h>
#include <vnet/session/segment_manager.h>
#include <vnet/udp/udp.h>
#include <vppinfra/interrupt.h>
#include <vppinfra/tw_timer_2t_2w_512sl.h>

/* Each direction has a fixed directory indexed by pair id. Only its
   producer grows the allocation, while the published length is zero. */
static u8 **payloads[2];

static inline u8 *ensure_payload (u32 id, bool active, u32 n);

enum
{
  PAIR_ACCEPTS,
  PAIR_RELEASES,
  PAIR_BLOCKED,
  PAIR_FORWARDED,
  PAIR_FULL,
  PAIR_DGRAM_DROPS,
};

static vlib_simple_counter_main_t pair_counters[] = {
  [PAIR_ACCEPTS] = { .stat_segment_name = "/mihomo/session/accepted" },
  [PAIR_RELEASES] = { .stat_segment_name = "/mihomo/session/released" },
  [PAIR_BLOCKED] = { .stat_segment_name = "/mihomo/session/blocked" },
  [PAIR_FORWARDED] = { .stat_segment_name = "/mihomo/session/forwarded-bytes" },
  [PAIR_DGRAM_DROPS] = { .stat_segment_name = "/mihomo/session/udp-tx-drops" },
  [PAIR_FULL] = { .stat_segment_name = "/mihomo/session/full" },
};

static_always_inline void
pair_count (u32 counter, u32 amount)
{
  vlib_increment_simple_counter (&pair_counters[counter], vlib_get_thread_index (), 0, amount);
}

typedef struct
{
  u32 capacity;
  u32 offset;
} pair_progress_t;

enum
{
  RX_OPEN,
  RX_FIN,
  RX_EOF,
};

typedef struct
{
  u8 rx_state; /* Published by this endpoint after FIN and again after drain. */
  bool shutdown;
} pair_side_t;

enum
{
  PAIR_FREE,
  PAIR_RESERVED,
  PAIR_CLOSING, /* Pending cleanup before successful accept. */
  PAIR_ACCEPTED,
  PAIR_RELEASED,
  PAIR_DIALING,
  PAIR_LOCAL,
};

#define UP_IDLE		  SESSION_INVALID_HANDLE
#define UP_REQUEST	  (SESSION_INVALID_HANDLE - 1)
#define UP_CONNECTING	  (SESSION_INVALID_HANDLE - 2)
#define UP_STREAM_REQUEST (SESSION_INVALID_HANDLE - 3)
/* During a stream handshake half_open routes cancellation to the
   callback owner. Only READY enables application traffic. */
#define UP_STREAM_OPENING (SESSION_INVALID_HANDLE - 4)
#define UP_DONE		  (SESSION_INVALID_HANDLE - 5)

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  /* Pending interrupts may read these atomic fields during slot reset. */
  session_handle_t upstream;
  session_handle_t half_open;
  session_handle_t client;
  u32 flow_index;
  u32 outbound_index;

  /* Only the owner needs the tuple before accept. UP_REQUEST hands it to
     the connect thread, which consumes it before publishing a new route. */
  union
  {
    struct
    {
      mihomo_tuple_t pending;
      ip4_address_t udp_target;
    };
    pair_progress_t progress[2];
  };
  u32 length[2];
  pair_side_t sides[2];
  u8 state; /* Client owner only. */
  bool connecting;
  bool udp;
  bool cancelled;
} session_pair_t;

STATIC_ASSERT_SIZEOF (pair_progress_t, 8);
STATIC_ASSERT_OFFSET_OF (session_pair_t, progress, 32);
STATIC_ASSERT_OFFSET_OF (session_pair_t, length, 48);
STATIC_ASSERT_OFFSET_OF (session_pair_t, cancelled, 63);

/* Each additional codec borrows a free slot from this pair's owner.
   Only the root has a transport handle, callbacks or an SFDP association. */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u32 outbound[MIHOMO_DIALER_DEPTH];
  u32 extra[MIHOMO_DIALER_DEPTH - 1];
  u8 count;
  bool packet;
  bool probe;
  bool activity; /* Authenticated datagram awaiting the SFDP owner, independent of FIN. */
} dial_path_t;

STATIC_ASSERT_SIZEOF (dial_path_t, CLIB_CACHE_LINE_BYTES);
static dial_path_t *paths;
static mihomo_io_t *pipes;

static_always_inline const session_outbound_t *
hop (const dial_path_t *path, u32 i)
{
  return &mihomo_session_main.outbounds[path->outbound[i] - 1];
}

/* Each extra slot owns the FIFO feeding its codec. The outermost
   codec uses the native Session or a stream callback (null terminal). */
static_always_inline mihomo_io_t *
hop_io (const dial_path_t *path, u32 i, mihomo_io_t *terminal)
{
  return i + 1 < path->count ? &pipes[path->extra[i]] : terminal;
}

static session_pair_t *pairs;

/* Builtin Session clients (e.g. TLS) dial the same proxy adapters as
   transparent ingress. The connect thread owns the client FIFO and slot.
   Only the existing pair interrupt crosses to a remote XHTTP worker. */
static transport_connection_t *local_streams;
static transport_proto_t stream_proto;

__clib_export u32
mihomo_session_stream_proto (void)
{
  return stream_proto;
}

static vlib_node_registration_t pair_node;

/* Slots follow the one-based pair index. Each owner starts on a new
   cache line. Only a mapped or overridden destination needs storage. */
typedef struct
{
  mihomo_sniff_t sniff;
  u32 timer_plus_one;
  u32 domain_plus_one;
} pair_target_t;

typedef struct
{
  char name[256];
} pair_domain_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  pair_domain_t *domains;
  u32 active;
  bool registered;
  tw_timer_wheel_2t_2w_512sl_t wheel;
} target_worker_t;

STATIC_ASSERT_SIZEOF (ingress_worker_t, CLIB_CACHE_LINE_BYTES);
STATIC_ASSERT_SIZEOF (session_pair_t, CLIB_CACHE_LINE_BYTES);
STATIC_ASSERT_SIZEOF (pair_target_t, 24);
STATIC_ASSERT_OFFSET_OF (pair_target_t, timer_plus_one, 16);
STATIC_ASSERT_OFFSET_OF (pair_target_t, domain_plus_one, 20);
STATIC_ASSERT (sizeof (pair_target_t) * PAIRS_PER_WORKER % CLIB_CACHE_LINE_BYTES == 0,
	       "owner targets must start on a cache line");
STATIC_ASSERT (sizeof (target_worker_t) % CLIB_CACHE_LINE_BYTES == 0, "timer alignment");

static pair_target_t *targets;
static target_worker_t *target_workers;

static void
set_domain (u32 id, const char *name)
{
  pair_target_t *target = &targets[id - 1];
  target_worker_t *owner = &target_workers[mihomo_pair_owner (id)];
  /* A request writer can run on another worker. Its pinned domain must
     stay at the same address while the ingress owner admits other pairs. */
  if (!owner->domains)
    _pool_init_fixed ((void **) &owner->domains, sizeof (pair_domain_t), PAIRS_PER_WORKER,
		      CLIB_CACHE_LINE_BYTES);
  if (!target->domain_plus_one)
    {
      pair_domain_t *domain;
      pool_get (owner->domains, domain);
      target->domain_plus_one = 1 + (domain - owner->domains);
    }
  clib_memcpy_fast (owner->domains[target->domain_plus_one - 1].name, name, strlen (name) + 1);
}

__clib_export const char *
mihomo_session_final_domain (u32 id)
{
  if (!id || id > vec_len (targets))
    return 0;
  u32 slot = targets[id - 1].domain_plus_one;
  return slot ? target_workers[mihomo_pair_owner (id)].domains[slot - 1].name : 0;
}

/* A transport dialer always targets the next server's literal IPv4 address.
   The innermost adapter alone receives the original DNS or sniffed name. */
__clib_export const char *
mihomo_session_target_domain (u32 id)
{
  return id < vec_len (paths) && paths[id].count ? 0 : mihomo_session_final_domain (id);
}

/* Control plane only, with workers stopped. Includes pending opens and
   cancelled pairs still waiting for their terminal callback. */
bool
pair_uses_outbound (u32 index)
{
  ingress_worker_t *w;
  vec_foreach (w, mihomo_session_main.workers)
    if (w->outbound_refs[index - 1])
      return true;
  return false;
}

/* A bit coalesces repeated FIFO notifications. Dispatch always reads
   the current route, never an endpoint pointer saved by another worker. */
static void
wake (u32 thread, u32 id)
{
  ASSERT (id && id < vec_len (pairs));
  if (thread == vlib_get_thread_index ())
    clib_interrupt_set (mihomo_session_main.workers[thread].pending, id);
  else
    {
      /* Both interrupt bitmaps use relaxed RMWs. Publish the route and
	 payload before the pair bit, and the pair bit before the node. */
      clib_atomic_fence_rel ();
      clib_interrupt_set_atomic (mihomo_session_main.workers[thread].pending, id);
      clib_atomic_fence_rel ();
    }
  vlib_node_set_interrupt_pending (vlib_get_main_by_index (thread), pair_node.index);
}

__clib_export void
mihomo_session_wake_pair (u32 thread, u32 id)
{
  wake (thread, id);
}

static void
wake_upstream (u32 id)
{
  session_handle_t sh = clib_atomic_load_acq_n (&pairs[id].upstream);
  if (sh == UP_REQUEST || sh == UP_CONNECTING)
    wake (transport_cl_thread (), id);
  else if (sh == UP_STREAM_OPENING)
    {
      session_handle_t bound = clib_atomic_load_acq_n (&pairs[id].half_open);
      if (bound != SESSION_INVALID_HANDLE &&
	  session_index_from_handle (bound) == SESSION_INVALID_INDEX)
	wake (session_thread_from_handle (bound), id);
    }
  else if (sh < UP_DONE)
    wake (session_thread_from_handle (sh), id);
}

void
pair_init (void)
{
  mihomo_session_main_t *sm = &mihomo_session_main;
  u32 n = vlib_get_n_threads ();
  for (u32 i = 0; i < ARRAY_LEN (pair_counters); i++)
    vlib_validate_simple_counter (&pair_counters[i], 0);
  vec_validate_aligned (sm->workers, n - 1, CLIB_CACHE_LINE_BYTES);
  vec_validate_aligned (pairs, n * PAIRS_PER_WORKER, CLIB_CACHE_LINE_BYTES);
  vec_validate_aligned (local_streams, PAIRS_PER_WORKER - 1, CLIB_CACHE_LINE_BYTES);
  vec_validate_aligned (paths, n * PAIRS_PER_WORKER, CLIB_CACHE_LINE_BYTES);
  vec_validate_aligned (pipes, n * PAIRS_PER_WORKER, CLIB_CACHE_LINE_BYTES);
  for (u32 side = 0; side < 2; side++)
    vec_validate_aligned (payloads[side], n * PAIRS_PER_WORKER - 1, CLIB_CACHE_LINE_BYTES);
  vec_validate_aligned (targets, n * PAIRS_PER_WORKER - 1, CLIB_CACHE_LINE_BYTES);
  vec_validate_aligned (target_workers, n - 1, CLIB_CACHE_LINE_BYTES);
  for (u32 i = 0; i < n; i++)
    {
      ASSERT (pointer_is_aligned (&sm->workers[i], CLIB_CACHE_LINE_BYTES));
      ASSERT (pointer_is_aligned (&pairs[i * PAIRS_PER_WORKER + 1], CLIB_CACHE_LINE_BYTES));
      ASSERT (pointer_is_aligned (&targets[i * PAIRS_PER_WORKER], CLIB_CACHE_LINE_BYTES));
      ASSERT (pointer_is_aligned (&target_workers[i], CLIB_CACHE_LINE_BYTES));
      if (vec_len (sm->outbounds))
	vec_validate_aligned (sm->workers[i].outbound_refs, vec_len (sm->outbounds) - 1,
			      CLIB_CACHE_LINE_BYTES);
      clib_interrupt_init (&sm->workers[i].pending, vec_len (pairs));
      for (u32 j = 1; j <= PAIRS_PER_WORKER; j++)
	{
	  u32 id = i * PAIRS_PER_WORKER + j;
	  pairs[id].upstream = UP_IDLE;
	  vec_add1 (sm->workers[i].free_slots, id);
	}
    }
}

static void
set_timeout (session_pair_t *p, u32 timeout)
{
  if (p->flow_index == ~0)
    return;
  sfdp_session_t *flow = sfdp_session_at_index (p->flow_index);
  ASSERT (flow->owning_thread_index == vlib_get_thread_index ());
  sfdp_timer_per_thread_data_t *ptd = sfdp_timer_get_per_thread_data (flow->owning_thread_index);
  sfdp_tenant_t *tenant = sfdp_tenant_at_index (&sfdp_main, flow->tenant_idx);
  sfdp_session_timer_update_maybe_past (&ptd->wheel, SFDP_SESSION_TIMER (flow), ptd->current_time,
					timeout == ~0 ? 0 : tenant->timeouts[timeout]);
}

/* SFDP supplies the flow key and lifetime. Keep one association per
   slot until its deletion callback, even while a connect is outstanding. */
u32
pair_reserve (u32 index, ip4_header_t *ip, u32 outbound_index)
{
  ingress_worker_t *w = &mihomo_session_main.workers[vlib_get_thread_index ()];
  if (mihomo_flow (index)->pair_index)
    {
      /* A listener may reject a SYN before it creates the child. Retry
	 within the same SFDP lifetime without consuming another slot. */
      u32 id = mihomo_flow (index)->pair_index;
      session_pair_t *p = &pairs[id];
      if (p->outbound_index != outbound_index || p->state != PAIR_RESERVED ||
	  clib_atomic_load_acq_n (&p->cancelled))
	return 0;
      if (!p->udp)
	set_timeout (p, SFDP_TIMEOUT_INDEX (EMBRYONIC));
      p->client = SESSION_INVALID_HANDLE;
      return id;
    }
  if (!vec_len (w->free_slots))
    {
      pair_count (PAIR_FULL, 1);
      return 0;
    }
  u32 id = vec_pop (w->free_slots);
  session_pair_t *p = &pairs[id];
  udp_header_t *ports = ip4_next_header (ip);
  p->flow_index = index;
  p->outbound_index = outbound_index;
  if (outbound_index)
    w->outbound_refs[outbound_index - 1]++;
  p->pending.src = ip->src_address;
  p->pending.dst = ip->dst_address;
  p->pending.sport = ports->src_port;
  p->pending.dport = ports->dst_port;
  p->udp = ip->protocol == IP_PROTOCOL_UDP;
  if (p->udp)
    p->udp_target = mihomo_fakeip_udp_target (index, ip->dst_address);
  p->client = SESSION_INVALID_HANDLE;
  clib_atomic_store_rel_n (&p->half_open, SESSION_INVALID_HANDLE);
  p->state = PAIR_RESERVED;
  mihomo_flow (index)->pair_index = id;
  return id;
}

/* One reference per reservation, including incomplete and cancelled opens.
   Only the pair owner writes its row. The control plane reads under barrier. */
static_always_inline void
release_outbound (u32 id)
{
  u32 index = pairs[id].outbound_index;
  if (index)
    {
      u16 *refs = mihomo_session_main.workers[mihomo_pair_owner (id)].outbound_refs;
      ASSERT (refs[index - 1]);
      refs[index - 1]--;
    }
}

void
pair_unreserve (u32 index)
{
  u32 id = mihomo_flow (index)->pair_index;
  ASSERT (id && mihomo_pair_owner (id) == vlib_get_thread_index () &&
	  pairs[id].state == PAIR_RESERVED);
  release_outbound (id);
  pairs[id].outbound_index = 0;
  pairs[id].state = PAIR_FREE;
  mihomo_flow (index)->pair_index = 0;
  vec_add1 (mihomo_session_main.workers[mihomo_pair_owner (id)].free_slots, id);
}

bool
pair_bind (u32 index, session_t *s)
{
  u32 id = mihomo_flow (index)->pair_index;
  if (!id || (s->opaque && s->opaque != id))
    return false;
  session_pair_t *p = &pairs[id];
  if (clib_atomic_load_acq_n (&p->cancelled) ||
      (p->client != SESSION_INVALID_HANDLE && p->client != s->handle))
    return false;
  /* SFDP observes only the client half of this connection. A repeated
     SYN or a half-close must not discard the binding before TCP finishes. */
  if ((!p->udp && p->state < PAIR_ACCEPTED) || p->connecting)
    set_timeout (p, SFDP_TIMEOUT_INDEX (EMBRYONIC));
  else if (!p->udp && p->outbound_index && p->sides[0].rx_state != RX_OPEN)
    set_timeout (p, SFDP_TIMEOUT_INDEX (TCP_ESTABLISHED));
  p->client = s->handle;
  s->opaque = id;
  return true;
}

static void
cancel_pair (u32 id)
{
  clib_atomic_store_rel_n (&pairs[id].cancelled, true);
  wake_upstream (id);
  wake (mihomo_pair_owner (id), id);
}

void
pair_detach (u32 id)
{
  mihomo_session_main_t *sm = &mihomo_session_main;
  ASSERT (mihomo_pair_owner (id) == vlib_get_thread_index ());
  session_pair_t *p = &pairs[id];
  mihomo_flow (p->flow_index)->pair_index = 0;
  p->flow_index = ~0;
  /* The accept notification is queued separately from ingress. Keep
     its binding alive if expiry wins the race with that callback. */
  if (p->state < PAIR_ACCEPTED && p->client != SESSION_INVALID_HANDLE)
    {
      session_t *s = session_get_from_handle_if_valid (p->client);
      if (s && s->opaque == id && s->session_state == SESSION_STATE_ACCEPTING &&
	  s->listener_handle == (p->udp ? sm->udp_listener : sm->listener))
	p->state = PAIR_CLOSING;
    }
  /* tcp4-listen can have created a child before the first ACK. */
  if (!p->udp && p->state < PAIR_ACCEPTED)
    {
      u8 result = SESSION_LOOKUP_RESULT_NONE;
      transport_connection_t *tc = session_lookup_connection_wt4 (
	0, &p->pending.dst, &p->pending.src, p->pending.dport, p->pending.sport,
	TRANSPORT_PROTO_TCP, mihomo_pair_owner (id), &result);
      if (tc && tcp_get_connection_from_transport (tc)->state == TCP_STATE_SYN_RCVD)
	{
	  session_t *s = session_get (tc->s_index, mihomo_pair_owner (id));
	  if (s->listener_handle == sm->listener && (!s->opaque || s->opaque == id))
	    {
	      /* Reset posts a deferred transport cleanup. Hold this slot
		 until SESSION_CLEANUP_SESSION even before accept. */
	      s->opaque = id;
	      p->client = s->handle;
	      p->state = PAIR_CLOSING;
	      session_reset (s);
	    }
	}
    }
  cancel_pair (id);
}

static void
release_path (u32 id)
{
  dial_path_t *path = &paths[id];
  ingress_worker_t *w = &mihomo_session_main.workers[mihomo_pair_owner (id)];
  for (u32 i = 1; i < path->count; i++)
    {
      u32 slot = path->extra[i - 1];
      const mihomo_stream_vft_t *vft = hop (path, i)->stream;
      if (path->packet)
	{
	  if (vft->datagram->release)
	    vft->datagram->release (slot);
	}
      else
	{
	  if (vft->tcp)
	    vft->tcp->release (slot);
	  segment_manager_dealloc_fifos (pipes[slot].rx_fifo, pipes[slot].tx_fifo);
	  pipes[slot] = (mihomo_io_t){};
	}
      w->outbound_refs[path->outbound[i] - 1]--;
      vec_add1 (w->free_slots, slot);
    }
  path->count = 0;
  path->packet = false;
}

static bool
reserve_path (u32 id)
{
  session_pair_t *p = &pairs[id];
  dial_path_t *path = &paths[id];
  int count = mihomo_dialer_resolve (p->outbound_index, p->udp, !path->probe, path->outbound);
  if (count <= 1)
    return count == 1;
  u32 owner = mihomo_pair_owner (id);
  ingress_worker_t *w = &mihomo_session_main.workers[owner];
  if (vec_len (w->free_slots) < count - 1)
    {
      pair_count (PAIR_FULL, 1);
      return false;
    }
  path->packet = p->udp && hop (path, 0)->stream->datagram->native_udp;
  session_t *client = session_get_from_handle_if_valid (p->client);
  if (!client)
    return false;
  u32 sm_index = segment_manager_handle_sm_index (client->rx_fifo->segment_handle);
  path->count = 1;
  for (u32 i = 1; i < count; i++)
    {
      u32 slot = vec_pop (w->free_slots);
      mihomo_io_t *io = &pipes[slot];
      if (!path->packet)
	{
	  io->handle = SESSION_INVALID_HANDLE;
	  if (segment_manager_alloc_session_fifos (segment_manager_get (sm_index), owner,
						   &io->rx_fifo, &io->tx_fifo))
	    {
	      vec_add1 (w->free_slots, slot);
	      release_path (id);
	      return false;
	    }
	  io->rx_fifo->vpp_sh = io->tx_fifo->vpp_sh = SESSION_INVALID_HANDLE;
	}
      path->extra[i - 1] = slot;
      w->outbound_refs[path->outbound[i] - 1]++;
      path->count++;
    }
  return true;
}

static void
request_upstream (u32 id)
{
  session_pair_t *p = &pairs[id];
  if (p->outbound_index)
    {
      const session_outbound_t *ob = &mihomo_session_main.outbounds[p->outbound_index - 1];
      const mihomo_stream_vft_t *stream = ob->stream;
      if (ob->dialer || (stream && stream->require_dialer && stream->require_dialer (ob->config)))
	{
	  if (!reserve_path (id))
	    {
	      cancel_pair (id);
	      return;
	    }
	  if (paths[id].count)
	    stream = hop (&paths[id], paths[id].count - 1)->stream;
	}
      if (!p->udp || (stream && stream->datagram) || paths[id].count)
	{
	  p->connecting = true;
	  set_timeout (p, SFDP_TIMEOUT_INDEX (EMBRYONIC));
	}
      /* XHTTP can reuse a parent on the calling worker. Only native
	 transport connects need to be handed to the connect thread. */
      if (stream && stream->open)
	{
	  clib_atomic_store_rel_n (&p->upstream, UP_STREAM_REQUEST);
	  wake (mihomo_pair_owner (id), id);
	}
      else
	{
	  clib_atomic_store_rel_n (&p->upstream, UP_REQUEST);
	  wake (transport_cl_thread (), id);
	}
    }
}

/* Session advances the owner's VPP wheel only while peeks are pending.
   Expiry posts the existing pair bit, never an asynchronous pointer. */
static void
sniff_update_time (f64 now, u8 thread)
{
  target_worker_t *t = &target_workers[thread];
  if (!t->active)
    {
      session_register_update_time_fn_w_thread (sniff_update_time, 0, thread);
      t->registered = false;
      return;
    }
  u32 *expired = tw_timer_expire_timers_2t_2w_512sl (&t->wheel, now);
  u32 *id;
  vec_foreach (id, expired)
    {
      ASSERT (mihomo_pair_owner (*id) == thread && targets[*id - 1].timer_plus_one);
      targets[*id - 1].timer_plus_one = 0;
      t->active--;
      wake (thread, *id);
    }
}

static void
sniff_arm (u32 id)
{
  u32 thread = mihomo_pair_owner (id);
  target_worker_t *t = &target_workers[thread];
  pair_target_t *target = &targets[id - 1];
  if (!t->registered)
    {
      if (!t->wheel.timers)
	tw_timer_wheel_init_2t_2w_512sl (&t->wheel, 0, .001, ~0);
      t->wheel.last_run_time = vlib_time_now (vlib_get_main ());
      session_register_update_time_fn_w_thread (sniff_update_time, 1, thread);
      t->registered = true;
    }
  f64 remaining = target->sniff.deadline - t->wheel.last_run_time;
  u64 ticks = 1 + (u64) (1000 * clib_max (0., remaining));
  target->timer_plus_one = 1 + tw_timer_start_2t_2w_512sl (&t->wheel, id, 0, ticks);
  t->active++;
}

static void
sniff_stop (u32 id)
{
  pair_target_t *target = &targets[id - 1];
  if (!target->timer_plus_one)
    return;
  target_worker_t *t = &target_workers[mihomo_pair_owner (id)];
  tw_timer_stop_2t_2w_512sl (&t->wheel, target->timer_plus_one - 1);
  target->timer_plus_one = 0;
  t->active--;
}

/* Resolve only on the SFDP owner, before publishing UP_REQUEST. A
   positive result is the one-based Session DPO. Zero uses direct TCP. */
__clib_export void
mihomo_session_decided (u32 index, int result, ip4_address_t dst)
{
  mihomo_session_main_t *sm = &mihomo_session_main;
  u32 id = mihomo_flow (index)->pair_index;
  if (!id)
    return;
  session_pair_t *p = &pairs[id];
  if (p->state != PAIR_ACCEPTED || p->flow_index != index || clib_atomic_load_acq_n (&p->cancelled))
    return;
  if (result < 0 ||
      (result && (pool_is_free_index (sm->outbounds, result - 1) ||
		  (!sm->outbounds[result - 1].connect_fn && !sm->outbounds[result - 1].stream) ||
		  (sm->outbounds[result - 1].stream && !sm->outbounds[result - 1].stream->open &&
		   !sm->outbounds[result - 1].stream->tcp))))
    {
      cancel_pair (id);
      return;
    }
  if (result)
    {
      release_outbound (id);
      p->outbound_index = result;
      sm->workers[mihomo_pair_owner (id)].outbound_refs[result - 1]++;
    }
  p->pending.dst = dst;
  request_upstream (id);
}

static void
decide_upstream (u32 id, const char *host)
{
  mihomo_session_main_t *sm = &mihomo_session_main;
  session_pair_t *p = &pairs[id];
  if (sm->outbounds[p->outbound_index - 1].name[0])
    {
      request_upstream (id);
      return;
    }
  ip4_address_t dst = p->pending.dst;
  int result = mihomo_sniff_decide (p->flow_index, host, mihomo_session_target_domain (id), &dst);
  if (result != -2)
    mihomo_session_decided (p->flow_index, result, dst);
}

static int
accept_session (session_t *s)
{
  mihomo_session_main_t *sm = &mihomo_session_main;
  u32 id = s->opaque;
  if (!id || id >= vec_len (pairs) || mihomo_pair_owner (id) != s->thread_index)
    return -1;
  session_pair_t *p = &pairs[id];
  if (p->state == PAIR_FREE || p->client != s->handle)
    return -1;
  p->state = PAIR_CLOSING;
  if (p->flow_index == ~0 || clib_atomic_load_acq_n (&p->cancelled) ||
      (!p->udp && sm->local_accept (p->flow_index)))
    {
      cancel_pair (id);
      session_close (s);
      return 0;
    }
  if (p->udp)
    {
      sfdp_session_at_index (p->flow_index)->state = SFDP_SESSION_STATE_ESTABLISHED;
      set_timeout (p, SFDP_TIMEOUT_INDEX (ESTABLISHED));
    }
  pair_count (PAIR_ACCEPTS, 1);
  p->state = PAIR_ACCEPTED;
  s->session_state = SESSION_STATE_READY;
  if (p->outbound_index && !p->udp)
    {
      pair_target_t *target = &targets[id - 1];
      char mapped[254];
      if (!mihomo_fakeip_flow_domain (sfdp_mk_flow_index (p->flow_index, SFDP_FLOW_FORWARD),
				      mapped))
	set_domain (id, mapped);
      if (mihomo_sniff_start (&target->sniff, clib_net_to_host_u16 (p->pending.dport),
			      p->pending.dst, mihomo_session_final_domain (id)))
	{
	  set_timeout (p, SFDP_TIMEOUT_INDEX (TCP_ESTABLISHED));
	  sniff_arm (id);
	  wake (s->thread_index, id);
	  return 0;
	}
      decide_upstream (id, 0);
      return 0;
    }
  request_upstream (id);
  return 0;
}

static const mihomo_dgram_vft_t *
datagram_adapter (session_pair_t *p)
{
  if (!p->udp || !p->outbound_index)
    return 0;
  const mihomo_stream_vft_t *stream = mihomo_session_main.outbounds[p->outbound_index - 1].stream;
  return stream ? stream->datagram : 0;
}

static_always_inline const mihomo_tcp_vft_t *
tcp_adapter (session_pair_t *p)
{
  if (p->udp || !p->outbound_index)
    return 0;
  const mihomo_stream_vft_t *stream = mihomo_session_main.outbounds[p->outbound_index - 1].stream;
  return stream ? stream->tcp : 0;
}

static void
upstream_done (u32 id)
{
  clib_atomic_store_rel_n (&pairs[id].upstream, UP_DONE);
  wake (mihomo_pair_owner (id), id);
}

static void
stream_notify (u32 id, mihomo_stream_event_t event)
{
  session_pair_t *p = &pairs[id];
  u32 thread = vlib_get_thread_index ();
  switch (event)
    {
    case MIHOMO_STREAM_BOUND:
      clib_atomic_store_rel_n (&p->half_open, session_make_handle (SESSION_INVALID_INDEX, thread));
      /* Check once on this owner in case cancellation raced publication. */
      wake (thread, id);
      return;
    case MIHOMO_STREAM_READY:
      clib_atomic_store_rel_n (&p->half_open, SESSION_INVALID_HANDLE);
      /* Only the thread field is meaningful for a byte stream. */
      clib_atomic_store_rel_n (&p->upstream, session_make_handle (SESSION_INVALID_INDEX, thread));
      wake (mihomo_pair_owner (id), id);
      break;
    case MIHOMO_STREAM_ERROR:
      clib_atomic_store_rel_n (&p->half_open, SESSION_INVALID_HANDLE);
      clib_atomic_store_rel_n (&p->cancelled, true);
      upstream_done (id);
      return;
    case MIHOMO_STREAM_EOF:
      clib_atomic_store_rel_n (&p->sides[1].rx_state, RX_FIN);
      break;
    case MIHOMO_STREAM_IO:
      break;
    }
  wake (thread, id);
}

static void
connect_upstream (u32 id)
{
  session_pair_t *p = &pairs[id];
  /* UP_REQUEST publishes the pinned DPO index. The owner cannot recycle
     this slot until the connect thread and both endpoints have finished. */
  mihomo_tuple_t client = p->pending;
  ip4_address_t dst = p->udp ? p->udp_target : client.dst;
  u16 dport = client.dport;
  clib_memset (p->progress, 0, sizeof (p->progress));
  const session_outbound_t *ob = &mihomo_session_main.outbounds[p->outbound_index - 1];
  if (clib_atomic_load_acq_n (&p->cancelled))
    {
      upstream_done (id);
      return;
    }
  const mihomo_dgram_vft_t *adapter = datagram_adapter (p);
  const mihomo_tcp_vft_t *tcp = tcp_adapter (p);
  dial_path_t *path = &paths[id];
  vnet_connect_args_t a = { .app_index = mihomo_session_main.app_index,
			    .api_context = id,
			    .sep_ext = SESSION_ENDPOINT_CFG_NULL };
  a.sep.is_ip4 = 1;
  a.sep.transport_proto =
    p->udp && (!adapter || adapter->native_udp) ? TRANSPORT_PROTO_UDP : TRANSPORT_PROTO_TCP;
  for (u32 i = 0;; i++)
    {
      u32 slot = i ? path->extra[i - 1] : id;
      if (adapter && adapter->open)
	{
	  const mihomo_packet_codec_t *codec = i ? datagram_adapter (p)->codec : 0;
	  u8 *block = ensure_payload (id, true, MIHOMO_PAIR_BLOCK_SIZE);
	  clib_atomic_store_rel_n (&p->upstream, UP_STREAM_OPENING);
	  if (adapter->open (ob->config, id, &client, &dst, dport, codec, block, stream_notify))
	    upstream_done (id);
	  return;
	}
      if (ob->stream && ob->stream->open && (!p->udp || i))
	{
	  clib_atomic_store_rel_n (&p->upstream, UP_STREAM_OPENING);
	  if (ob->stream->open (ob->config, id, &dst, dport, stream_notify))
	    upstream_done (id);
	  return;
	}
      if (adapter)
	{
	  adapter->prepare (ob->config, slot, &a.sep_ext, &client.src, client.sport, &dst, dport);
	  if (path->packet && i + 1 < path->count &&
	      hop (path, i + 1)->stream->datagram->native_udp)
	    adapter->link (slot, path->extra[i]);
	}
      else if (tcp)
	tcp->prepare (ob->config, slot, &a.sep_ext, &dst, dport);
      if (i + 1 >= path->count)
	break;
      dst = a.sep.ip.ip4;
      dport = a.sep.port;
      ob = hop (path, i + 1);
      adapter = path->packet ? ob->stream->datagram : 0;
      tcp = path->packet ? 0 : ob->stream->tcp;
    }
  clib_atomic_store_rel_n (&p->upstream, UP_CONNECTING);
  if (a.sep.transport_proto == TRANSPORT_PROTO_TCP)
    clib_atomic_store_rel_n (&p->half_open, UP_CONNECTING);
  if (adapter || tcp ? vnet_connect (&a) : ob->connect_fn (&a, &dst, dport))
    {
      clib_atomic_store_rel_n (&p->half_open, SESSION_INVALID_HANDLE);
      upstream_done (id);
    }
  else if (a.sep.transport_proto == TRANSPORT_PROTO_TCP)
    clib_atomic_store_rel_n (&p->half_open, a.sh);
}

static int
connected (u32 wrk, u32 id, session_t *s, session_error_t error)
{
  if (error || !s)
    {
      upstream_done (id);
      return 0;
    }
  s->opaque = id;
  clib_atomic_store_rel_n (&pairs[id].upstream, s->handle);
  wake (mihomo_pair_owner (id), id);
  wake (s->thread_index, id);
  return 0;
}

static void
half_cleanup (session_t *s)
{
  u32 id = s->opaque;
  /* Aborted half-opens do not receive a connected callback. */
  if (s->flags & SESSION_F_APP_CLOSED)
    upstream_done (id);
  clib_atomic_store_rel_n (&pairs[id].half_open, SESSION_INVALID_HANDLE);
  wake (mihomo_pair_owner (id), id);
}

static void
migrated (session_t *s, session_handle_t handle)
{
  u32 id = s->opaque;
  clib_atomic_store_rel_n (&pairs[id].upstream, handle);
  wake (session_thread_from_handle (handle), id);
}

static int
notify_io (session_t *s)
{
  wake (s->thread_index, s->opaque);
  return 0;
}

static void
disconnected (session_t *s)
{
  u32 id = s->opaque;
  session_pair_t *p = &pairs[id];
  if (!id || !p->outbound_index || (p->udp && (!paths[id].count || paths[id].packet)))
    {
      session_close (s);
      return;
    }
  if (s->listener_handle == mihomo_session_main.listener && !p->connecting)
    set_timeout (p, SFDP_TIMEOUT_INDEX (TCP_ESTABLISHED));
  pair_side_t *side = &p->sides[s->listener_handle != mihomo_session_main.listener];
  if (side->rx_state == RX_OPEN)
    clib_atomic_store_rel_n (&side->rx_state, RX_FIN);
  wake (s->thread_index, id);
}

static void
reset_session (session_t *s)
{
  if (s->opaque)
    cancel_pair (s->opaque);
  session_close (s);
}

static void
cleanup (session_t *s, session_cleanup_ntf_t ntf)
{
  mihomo_session_main_t *sm = &mihomo_session_main;
  if (!s->opaque)
    return;
  u32 id = s->opaque;
  if (ntf == SESSION_CLEANUP_TRANSPORT)
    {
      /* A timed-out transport may still be waiting for the app close. */
      if (s->session_state == SESSION_STATE_TRANSPORT_DELETED && !(s->flags & SESSION_F_APP_CLOSED))
	{
	  cancel_pair (id);
	  session_close (s);
	}
      return;
    }
  session_pair_t *p = &pairs[id];
  if (s->listener_handle == sm->listener || s->listener_handle == sm->udp_listener)
    {
      if (p->client != s->handle)
	return;
      p->client = SESSION_INVALID_HANDLE;
      if (p->state == PAIR_ACCEPTED)
	{
	  pair_count (PAIR_RELEASES, 1);
	  p->state = PAIR_RELEASED;
	}
      else
	p->state = PAIR_RESERVED;
      wake (mihomo_pair_owner (id), id);
    }
  else
    upstream_done (id);
}

static int
segment_event (u32 wrk, u64 handle)
{
  return 0;
}

session_cb_vft_t mihomo_session_callbacks = {
  .add_segment_callback = segment_event,
  .del_segment_callback = segment_event,
  .session_accept_callback = accept_session,
  .session_connected_callback = connected,
  .session_disconnect_callback = disconnected,
  .session_reset_callback = reset_session,
  .session_cleanup_callback = cleanup,
  .half_open_cleanup_callback = half_cleanup,
  .session_migrate_callback = migrated,
  .builtin_app_rx_callback = notify_io,
  .builtin_app_tx_callback = notify_io,
};

static void
wake_peer (u32 id, bool active)
{
  if (active)
    wake (mihomo_pair_owner (id), id);
  else
    wake_upstream (id);
}

/* Reuse only full stream blocks on the current worker. A published block
   belongs to its pair until the consumer has acknowledged the last byte. */
static_always_inline u8 *
take_block (ingress_worker_t *w)
{
  if (w->n_spare)
    return w->spare[--w->n_spare];
  return clib_mem_alloc_aligned (MIHOMO_PAIR_BLOCK_SIZE, CLIB_CACHE_LINE_BYTES);
}

static_always_inline void
release_payload (u32 id, bool active)
{
  u8 *data = payloads[active][id - 1];
  if (!data)
    return;
  ingress_worker_t *w = &mihomo_session_main.workers[vlib_get_thread_index ()];
  pair_progress_t *progress = &pairs[id].progress[active];
  if (progress->capacity == MIHOMO_PAIR_BLOCK_SIZE && w->n_spare < ARRAY_LEN (w->spare))
    w->spare[w->n_spare++] = data;
  else
    clib_mem_free (data);
  payloads[active][id - 1] = 0;
  progress->capacity = 0;
}

static_always_inline u8 *
ensure_payload (u32 id, bool active, u32 n)
{
  pair_progress_t *progress = &pairs[id].progress[active];
  u8 **data = &payloads[active][id - 1];
  if (PREDICT_FALSE (n > progress->capacity))
    {
      ingress_worker_t *w = &mihomo_session_main.workers[vlib_get_thread_index ()];
      release_payload (id, active);
      progress->capacity = max_pow2 (n);
      *data = progress->capacity == MIHOMO_PAIR_BLOCK_SIZE ?
		take_block (w) :
		clib_mem_alloc_aligned (progress->capacity, CLIB_CACHE_LINE_BYTES);
    }
  return *data;
}

static void
read_block (session_t *s, u32 id, bool active)
{
  session_pair_t *p = &pairs[id];
  pair_side_t *out = &p->sides[active];
  if (clib_atomic_load_acq_n (&p->length[active]) || out->rx_state == RX_EOF)
    return;

  svm_fifo_t *rx = s->rx_fifo;
  svm_fifo_unset_event (rx);
  u32 available = svm_fifo_max_dequeue_cons (rx);
  if (!available)
    {
      if (out->rx_state == RX_FIN)
	{
	  clib_atomic_store_rel_n (&out->rx_state, RX_EOF);
	  wake_peer (id, active);
	}
      return;
    }

  u32 n = clib_min (available, MIHOMO_PAIR_BLOCK_SIZE);
  if (p->udp)
    {
      session_dgram_pre_hdr_t hdr;
      if (svm_fifo_peek (rx, 0, sizeof (hdr), (u8 *) &hdr) != sizeof (hdr) ||
	  available < sizeof (session_dgram_hdr_t) ||
	  hdr.data_length > available - sizeof (session_dgram_hdr_t))
	return;
      n = sizeof (session_dgram_hdr_t) + hdr.data_length;
    }
  if (n > 65536)
    {
      cancel_pair (id);
      return;
    }
  u8 *data = ensure_payload (id, active, n);
  if (svm_fifo_dequeue (rx, n, data) != n || !mihomo_notify_rx (rx, s->handle, n))
    {
      cancel_pair (id);
      return;
    }
  clib_atomic_store_rel_n (&p->length[active], n);
  wake_peer (id, active);
}

static inline void
finish_side (session_t *s, session_pair_t *p, bool active)
{
  pair_side_t *in = &p->sides[!active];
  pair_side_t *side = &p->sides[active];
  /* The producer publishes EOF only after its final block was consumed.
     TCP sends FIN behind data still queued in the destination TX FIFO. */
  if (!side->shutdown && clib_atomic_load_acq_n (&in->rx_state) == RX_EOF)
    {
      side->shutdown = true;
      if (side->rx_state == RX_OPEN)
	session_half_close (s, 0);
    }
  if (side->shutdown && side->rx_state == RX_EOF)
    session_close (s);
}

/* Publish the empty block only after the consumer has reset its offset. */
static_always_inline bool
advance_block (u32 id, bool active, u32 length, u32 written)
{
  session_pair_t *p = &pairs[id];
  pair_progress_t *progress = &p->progress[!active];
  progress->offset += written;
  if (progress->offset < length)
    {
      pair_count (PAIR_BLOCKED, 1);
      return false;
    }
  progress->offset = 0;
  clib_atomic_store_rel_n (&p->length[!active], 0);
  wake_peer (id, active);
  return true;
}

static void
write_block (session_t *s, u32 id, bool active)
{
  session_pair_t *p = &pairs[id];
  svm_fifo_t *tx = s->tx_fifo;
  u32 length = clib_atomic_load_acq_n (&p->length[!active]);
  if (length)
    {
      pair_progress_t *progress = &p->progress[!active];
      u32 remaining = length - progress->offset;
      u32 space = svm_fifo_max_enqueue_prod (tx);
      if (!space || (p->udp && space < remaining))
	{
	  pair_count (PAIR_BLOCKED, 1);
	  svm_fifo_add_want_deq_ntf (tx, SVM_FIFO_WANT_DEQ_NOTIF);
	  return;
	}
      u32 n = clib_min (space, remaining);
      svm_fifo_seg_t seg = { .data = payloads[!active][id - 1] + progress->offset, .len = n };
      if (svm_fifo_enqueue_segments (tx, &seg, 1, 0) != n)
	{
	  cancel_pair (id);
	  return;
	}
      pair_count (PAIR_FORWARDED, n - (p->udp ? sizeof (session_dgram_hdr_t) : 0));
      if (!active)
	set_timeout (p, p->udp ? SFDP_TIMEOUT_INDEX (ESTABLISHED) :
				 SFDP_TIMEOUT_INDEX (TCP_ESTABLISHED));
      if (!mihomo_notify_tx (tx, s->handle))
	{
	  cancel_pair (id);
	  return;
	}
      if (!advance_block (id, active, length, n))
	{
	  svm_fifo_add_want_deq_ntf (tx, SVM_FIFO_WANT_DEQ_NOTIF);
	  return;
	}
    }

  finish_side (s, p, active);
}

static bool
service_datagram (u32 id, session_t *s, mihomo_io_t *io, bool draining)
{
  session_pair_t *p = &pairs[id];
  const mihomo_dgram_vft_t *adapter = datagram_adapter (p);
  if (paths[id].count && paths[id].packet)
    adapter = hop (&paths[id], paths[id].count - 1)->stream->datagram;
  u32 length = draining ? 0 : clib_atomic_load_acq_n (&p->length[0]);
  u32 header = sizeof (session_dgram_hdr_t);
  const u8 *data = length ? payloads[0][id - 1] + header : 0;
  bool activity = false;
  u32 size = length ? length - header : 0;
  int rv;
  if (adapter->pump)
    rv = adapter->pump (id, payloads[1][id - 1], data, size, &activity);
  else if (adapter->tunnel)
    {
      mihomo_io_t native;
      if (!io)
	{
	  native = mihomo_session_io (s);
	  io = &native;
	}
      rv = adapter->tunnel (id, io, data, size, &activity);
    }
  else
    rv = adapter->service (id, s, data, size, &activity);
  if (activity)
    {
      clib_atomic_store_rel_n (&paths[id].activity, true);
      wake (mihomo_pair_owner (id), id);
    }
  if (rv < 0)
    return false;
  else if (length && rv)
    {
      if (rv == MIHOMO_DGRAM_DROPPED)
	pair_count (PAIR_DGRAM_DROPS, 1);
      else
	pair_count (PAIR_FORWARDED, size);
      clib_atomic_store_rel_n (&p->length[0], 0);
      wake (mihomo_pair_owner (id), id);
    }
  else if (length)
    pair_count (PAIR_BLOCKED, 1);

  return true;
}

/* Each invocation moves at most one pair block per edge and direction.
   Only progress schedules another pass. Full links wait for downstream IO. */
static bool
pull_path (u32 id, mihomo_io_t *terminal, bool *eof)
{
  dial_path_t *path = &paths[id];
  u32 thread = vlib_get_thread_index ();
  bool progress = false;
  for (u32 i = path->count - 1; i; i--)
    {
      u32 slot = path->extra[i - 1];
      const mihomo_stream_vft_t *vft = hop (path, i)->stream;
      mihomo_io_t *io = hop_io (path, i, terminal);
      pipes[slot].thread_index = thread;
      svm_fifo_t *rx = pipes[slot].rx_fifo;
      u32 space = clib_min (MIHOMO_PAIR_BLOCK_SIZE, svm_fifo_max_enqueue_prod (rx));
      if (!space)
	{
	  *eof = false;
	  continue;
	}
      /* Both codecs support short reads. Publish only the bytes produced
	 in this span, even when a record crosses a FIFO chunk boundary. */
      svm_fifo_seg_t seg;
      if (svm_fifo_provision_chunks (rx, &seg, 1, space) != 1)
	return false;
      u32 head = io ? io->rx_fifo->shr->head : 0;
      int n = io ? vft->tcp->read (slot, io, seg.data, seg.len, *eof) :
		   (*eof ? 0 : vft->read (id, seg.data, seg.len));
      if (n < 0)
	return false;
      if (n)
	{
	  ASSERT (n <= seg.len);
	  svm_fifo_enqueue_nocopy (rx, n);
	  progress = true;
	  *eof = false;
	}
      /* A partial record can free a full link without yielding plaintext. */
      else if (io && io != terminal && io->rx_fifo->shr->head != head)
	progress = true;
    }
  if (progress)
    wake (thread, id);
  return true;
}

static bool
push_path (u32 id, mihomo_io_t *terminal, bool *pending)
{
  dial_path_t *path = &paths[id];
  bool progress = false;
  for (u32 i = 1; i < path->count; i++)
    {
      u32 slot = path->extra[i - 1];
      const mihomo_stream_vft_t *vft = hop (path, i)->stream;
      mihomo_io_t *io = hop_io (path, i, terminal);
      svm_fifo_t *tx = pipes[slot].tx_fifo;
      u32 available = svm_fifo_max_dequeue_cons (tx);
      if (!available)
	continue;
      svm_fifo_seg_t seg;
      u32 segments = 1;
      u32 size =
	svm_fifo_segments (tx, 0, &seg, &segments, clib_min (available, MIHOMO_PAIR_BLOCK_SIZE));
      if (!size)
	return false;
      int n = io ? vft->tcp->write (slot, io, seg.data, size) : vft->write (id, seg.data, size);
      if (n < 0 || (n && svm_fifo_dequeue_drop (tx, n) != n))
	return false;
      progress |= n > 0;
      *pending |= n < available;
    }
  if (progress)
    wake (vlib_get_thread_index (), id);
  return true;
}

static inline bool
stream_upload (u32 id, const mihomo_stream_vft_t *vft, mihomo_io_t *io, bool closed)
{
  session_pair_t *p = &pairs[id];
  u32 length = clib_atomic_load_acq_n (&p->length[0]);
  if (closed)
    return !length;
  /* Native codecs may need to send a handshake before the first payload. */
  if (!length)
    return !io || p->sides[1].shutdown || vft->tcp->write (id, io, 0, 0) >= 0;

  u32 offset = p->progress[0].offset;
  const u8 *src = payloads[0][id - 1] + offset;
  u32 remaining = length - offset;
  int n = io ? vft->tcp->write (id, io, src, remaining) : vft->write (id, src, remaining);
  if (n < 0)
    return false;
  pair_count (PAIR_FORWARDED, n);
  advance_block (id, true, length, n);
  return true;
}

static inline bool
stream_download (u32 id, const mihomo_stream_vft_t *vft, mihomo_io_t *io, bool eof)
{
  session_pair_t *p = &pairs[id];
  if (p->sides[1].rx_state == RX_EOF || clib_atomic_load_acq_n (&p->length[1]))
    return true;

  u8 *data = ensure_payload (id, true, MIHOMO_PAIR_BLOCK_SIZE);
  u32 head = io ? io->rx_fifo->shr->head : 0;
  int n = io ? vft->tcp->read (id, io, data, MIHOMO_PAIR_BLOCK_SIZE, eof) :
	       vft->read (id, data, MIHOMO_PAIR_BLOCK_SIZE);
  if (n > 0)
    {
      clib_atomic_store_rel_n (&p->length[1], n);
      wake_peer (id, true);
      return true;
    }
  u32 thread = vlib_get_thread_index ();
  release_payload (id, true);
  if (n < 0)
    return false;
  if (eof)
    {
      clib_atomic_store_rel_n (&p->sides[1].rx_state, RX_EOF);
      wake_peer (id, true);
    }
  else if (paths[id].count && io->rx_fifo->shr->head != head)
    wake (thread, id);
  return true;
}

/* As with a Session upstream, each direction has one outstanding block.
   A packet-up client FIN stops uploads. The download remains open for
   the response until the transport reports EOF or times out. */
static void
service_stream (u32 id, session_t *s)
{
  session_pair_t *p = &pairs[id];
  const mihomo_stream_vft_t *vft = mihomo_session_main.outbounds[p->outbound_index - 1].stream;
  dial_path_t *path = &paths[id];
  mihomo_io_t native;
  if (s)
    native = mihomo_session_io (s);
  mihomo_io_t *terminal = s ? &native : 0;
  mihomo_io_t *io = hop_io (path, 0, terminal);
  bool eof = p->sides[1].rx_state == RX_FIN;
  bool closed = !s && eof;
  bool pending = false;
  if (clib_atomic_load_acq_n (&p->cancelled))
    goto close;
  if (!s && p->udp && (!path->count || path->packet))
    {
      if (closed || !service_datagram (id, 0, 0, false))
	goto close;
      return;
    }
  if (closed && !path->count)
    {
      if (clib_atomic_load_acq_n (&p->length[1]))
	return;
      clib_atomic_store_rel_n (&p->sides[1].rx_state, RX_EOF);
      upstream_done (id);
      return;
    }
  if (path->count && !pull_path (id, terminal, &eof))
    goto close;
  if (p->udp)
    {
      /* A final stream read may have filled one or more tunnel batches.
	 Drain them before closing, without writing to a finished transport. */
      u32 head = io->rx_fifo->shr->head;
      bool draining = p->sides[1].rx_state == RX_FIN;
      if (!service_datagram (id, s, io, draining))
	goto close;
      bool consumed = io->rx_fifo->shr->head != head;
      if (consumed)
	wake (vlib_get_thread_index (), id);
      if (draining)
	{
	  if (eof && !consumed)
	    goto close;
	  return;
	}
    }
  else if (!stream_upload (id, vft, io, closed) || !stream_download (id, vft, io, eof))
    goto close;
  if (closed)
    {
      if (p->sides[1].rx_state == RX_EOF)
	upstream_done (id);
      return;
    }
  if (path->count && !push_path (id, terminal, &pending))
    goto close;
  if (s && !p->udp && !pending)
    finish_side (s, p, true);
  return;
close:
  if (s)
    {
      cancel_pair (id);
      return;
    }
  if (!closed)
    {
      if (path->count)
	vft = hop (path, path->count - 1)->stream;
      vft->close (id);
    }
  clib_atomic_store_rel_n (&p->cancelled, true);
  upstream_done (id);
}

static void
service_side (u32 id, session_handle_t sh, bool active)
{
  mihomo_session_main_t *sm = &mihomo_session_main;
  session_pair_t *p = &pairs[id];
  session_t *s = session_get_from_handle_if_valid (sh);
  if (!s || s->opaque != id || (s->flags & SESSION_F_APP_CLOSED))
    return;
  const mihomo_dgram_vft_t *adapter = active ? datagram_adapter (p) : 0;
  if (active && p->udp && (!adapter || adapter->native_udp) &&
      s->session_state == SESSION_STATE_OPENED)
    {
      udp_connection_t *uc = udp_connection_get (s->connection_index, s->thread_index);
      if (!uc || (uc->flags & UDP_CONN_F_MIGRATED))
	return; /* The migrate callback will wake the new owner. */
    }
  if (s->flags & SESSION_F_IS_MIGRATING)
    session_migrate_accept (s);
  if (clib_atomic_load_acq_n (&p->cancelled))
    {
      if (p->udp && (!adapter || adapter->native_udp))
	session_close (s);
      else
	session_reset (s);
      return;
    }
  /* A client may have data or FIN while the tuple is still in use.
     connected() wakes the owner to drain its FIFO after publishing the handle. */
  if ((!active && clib_atomic_load_acq_n (&p->upstream) > UP_DONE) ||
      s->session_state == SESSION_STATE_TRANSPORT_DELETED)
    return;
  /* After remote stream EOF there is no upload consumer. Reject any
     trailing client data instead of pinning a block until SFDP expiry. */
  if (!active && clib_atomic_load_acq_n (&p->upstream) == UP_DONE &&
      sm->outbounds[p->outbound_index - 1].stream &&
      (clib_atomic_load_acq_n (&p->length[0]) || svm_fifo_max_dequeue_cons (s->rx_fifo)))
    {
      cancel_pair (id);
      return;
    }
  if (adapter && (!paths[id].count || paths[id].packet))
    {
      if (!service_datagram (id, s, 0, false))
	cancel_pair (id);
      return;
    }
  if (active && (tcp_adapter (p) || paths[id].count))
    {
      service_stream (id, s);
      return;
    }
  read_block (s, id, active);
  write_block (s, id, active);
}

static transport_connection_t *
local_stream (u32 id)
{
  ASSERT (mihomo_pair_owner (id) == transport_cl_thread ());
  return local_streams + (id - 1) % PAIRS_PER_WORKER;
}

static transport_connection_t *
stream_get (u32 id, clib_thread_index_t thread)
{
  return local_stream (id);
}

static transport_connection_t *
stream_get_ho (u32 id)
{
  return stream_get (id, transport_cl_thread ());
}

static int
stream_connect (transport_endpoint_cfg_t *tep)
{
  session_endpoint_cfg_t *sep = (session_endpoint_cfg_t *) tep;
  transport_endpt_ext_cfg_t *ext =
    session_endpoint_get_ext_cfg (sep, TRANSPORT_ENDPT_EXT_CFG_STREAM);
  mihomo_session_main_t *sm = &mihomo_session_main;
  if (!sep->is_ip4 || !ext || ext->len < sizeof (ext->stream) ||
      ext->stream.protocol != stream_proto || !sm->workers)
    return SESSION_E_INVALID;
  const char *domain = 0;
  u32 len = ext->len - sizeof (ext->stream);
  if (len)
    {
      domain = (const char *) (ext->data + sizeof (ext->stream));
      if (!(ext->stream.flags & MIHOMO_STREAM_USE_HOSTNAME) || len < 2 ||
	  len > sizeof (((pair_domain_t *) 0)->name) || strnlen (domain, len) != len - 1)
	return SESSION_E_INVALID;
    }
  else if (ext->stream.flags & MIHOMO_STREAM_USE_HOSTNAME)
    {
      transport_endpt_ext_cfg_t *crypto =
	session_endpoint_get_ext_cfg (sep, TRANSPORT_ENDPT_EXT_CFG_CRYPTO);
      if (!crypto || crypto->len != sizeof (crypto->crypto))
	return SESSION_E_INVALID;
      domain = (const char *) crypto->crypto.hostname;
      if (!*domain || strnlen (domain, sizeof (crypto->crypto.hostname)) >=
			sizeof (((pair_domain_t *) 0)->name))
	return SESSION_E_INVALID;
    }
  u32 index = ext->stream.context;
  if (!index || pool_is_free_index (sm->outbounds, index - 1))
    return SESSION_E_INVALID;
  session_outbound_t *ob = sm->outbounds + index - 1;
  if (!ob->stream || (!ob->stream->open && !ob->stream->tcp))
    return SESSION_E_REFUSED;
  u32 thread = transport_cl_thread ();
  ingress_worker_t *w = sm->workers + thread;
  if (!vec_len (w->free_slots))
    return SESSION_E_ALLOC;
  u32 id = vec_pop (w->free_slots);
  session_pair_t *p = pairs + id;
  p->flow_index = ~0;
  p->state = PAIR_DIALING;
  paths[id].probe = (ext->stream.flags & MIHOMO_STREAM_PROBE) != 0;
  if (domain)
    set_domain (id, domain);
  p->outbound_index = index;
  w->outbound_refs[index - 1]++;
  p->client = SESSION_INVALID_HANDLE;
  p->half_open = SESSION_INVALID_HANDLE;
  p->pending = (mihomo_tuple_t){ .dst = sep->ip.ip4, .dport = sep->port };
  transport_connection_t *tc = local_stream (id);
  *tc = (transport_connection_t){};
  tc->c_index = id;
  tc->thread_index = thread;
  tc->is_ip4 = 1;
  tc->proto = stream_proto;
  tc->rmt_ip = sep->ip;
  tc->rmt_port = sep->port;
  tc->flags = TRANSPORT_CONNECTION_F_NO_LOOKUP;
  wake (thread, id);
  return id;
}

static void
stream_release (u32 id)
{
  session_pair_t *p = pairs + id;
  p->state = PAIR_RELEASED;
  p->client = SESSION_INVALID_HANDLE;
  cancel_pair (id);
}

static void
stream_cleanup (u32 id, clib_thread_index_t thread)
{
  stream_release (id);
}

static void
stream_closed (transport_connection_t *tc)
{
  stream_release (tc->c_index);
}

static void
stream_close (u32 id, clib_thread_index_t thread)
{
  transport_connection_t *tc = stream_get (id, thread);
  session_transport_closed_notify (tc);
  session_transport_delete_request (tc, stream_closed);
}

static void
stream_half_close (u32 id, clib_thread_index_t thread, u8 is_rx)
{
  if (!is_rx)
    {
      pairs[id].sides[0].rx_state = RX_FIN;
      wake (thread, id);
    }
}

static int
stream_tx (void *session, transport_send_params_t *sp)
{
  session_t *s = session;
  sp->flags |= TRANSPORT_SND_F_DESCHED;
  wake (s->thread_index, s->connection_index);
  return 0;
}

static int
stream_rx (transport_connection_t *tc)
{
  wake (tc->thread_index, tc->c_index);
  return 0;
}

static u8 *
format_stream (u8 *s, va_list *args)
{
  return format (s, "mihomo stream %u", va_arg (*args, u32));
}

static clib_error_t *
stream_init (vlib_main_t *vm)
{
  static const transport_proto_vft_t vft = {
    .connect = stream_connect,
    .get_connection = stream_get,
    .get_half_open = stream_get_ho,
    .close = stream_close,
    .reset = stream_close,
    .half_close = stream_half_close,
    .cleanup = stream_cleanup,
    .cleanup_ho = stream_release,
    .custom_tx = stream_tx,
    .app_rx_evt = stream_rx,
    .format_connection = format_stream,
    .format_half_open = format_stream,
    .transport_options = {
      .name = "mihomo-stream", .short_name = "M",
      .tx_type = TRANSPORT_TX_INTERNAL, .service_type = TRANSPORT_SERVICE_VC,
    },
  };
  stream_proto = transport_register_new_protocol (&vft, FIB_PROTOCOL_IP4, ~0);
  return 0;
}

VLIB_INIT_FUNCTION (stream_init) = { .runs_after = VLIB_INITS ("session_main_init") };

static void
stream_ready (u32 id)
{
  session_pair_t *p = pairs + id;
  transport_connection_t *tc = local_stream (id);
  /* The connect notification replaces s_index with the established
     session. Retire the original half-open after queuing CONNECTED. */
  u32 half_open = tc->s_index;
  int rv = session_stream_connect_notify (tc, SESSION_E_NONE);
  u32 established = tc->s_index;
  tc->s_index = half_open;
  session_half_open_delete_notify (tc);
  if (rv)
    {
      stream_release (id);
      return;
    }
  tc->s_index = established;
  p->client = session_make_handle (established, tc->thread_index);
  p->state = PAIR_LOCAL;
  request_upstream (id);
}

static void
service_local (u32 id, session_handle_t up)
{
  session_pair_t *p = pairs + id;
  transport_connection_t *tc = local_stream (id);
  session_t *s = session_get_from_handle (p->client);
  if (s->session_state != SESSION_STATE_READY)
    return;
  if (clib_atomic_load_acq_n (&p->cancelled))
    {
      session_transport_reset_notify (tc);
      return;
    }
  if (up > UP_DONE)
    return;
  /* From the transport side the application TX FIFO is the source. */
  if (up < UP_DONE && !clib_atomic_load_acq_n (&p->length[0]))
    {
      svm_fifo_unset_event (s->tx_fifo);
      u32 n = clib_min (svm_fifo_max_dequeue_cons (s->tx_fifo), MIHOMO_PAIR_BLOCK_SIZE);
      if (n)
	{
	  u8 *data = ensure_payload (id, false, n);
	  int read = svm_fifo_dequeue (s->tx_fifo, n, data);
	  ASSERT (read == n);
	  if (svm_fifo_needs_deq_ntf (s->tx_fifo, n))
	    session_dequeue_notify (s);
	  clib_atomic_store_rel_n (&p->length[0], n);
	  wake_upstream (id);
	}
      else if (p->sides[0].rx_state == RX_FIN)
	{
	  clib_atomic_store_rel_n (&p->sides[0].rx_state, RX_EOF);
	  wake_upstream (id);
	}
    }
  u32 length = clib_atomic_load_acq_n (&p->length[1]);
  if (length)
    {
      u32 off = p->progress[1].offset;
      int written = svm_fifo_enqueue (s->rx_fifo, length - off, payloads[1][id - 1] + off);
      if (written <= 0 || (u32) written < length - off)
	svm_fifo_add_want_deq_ntf (s->rx_fifo, SVM_FIFO_WANT_DEQ_NOTIF);
      if (written > 0)
	{
	  advance_block (id, false, length, written);
	  session_enqueue_notify (s);
	}
    }
  else if (up == UP_DONE)
    session_transport_closing_notify (tc);
}

static void
service_owner (u32 id)
{
  session_pair_t *p = &pairs[id];
  if (p->state == PAIR_FREE)
    return;
  session_handle_t up = clib_atomic_load_acq_n (&p->upstream);
  if (p->state == PAIR_DIALING)
    {
      stream_ready (id);
      return;
    }
  if (p->state == PAIR_LOCAL)
    {
      service_local (id, up);
      return;
    }
  if (p->state == PAIR_ACCEPTED)
    {
      if (p->udp && clib_atomic_swap_acq_n (&paths[id].activity, false))
	{
	  p->connecting = false;
	  set_timeout (p, SFDP_TIMEOUT_INDEX (ESTABLISHED));
	}
      if (!p->udp && p->connecting && up < UP_DONE)
	{
	  p->connecting = false;
	  set_timeout (p, SFDP_TIMEOUT_INDEX (TCP_ESTABLISHED));
	}
      if (up == UP_DONE && !p->sides[0].shutdown &&
	  (!mihomo_session_main.outbounds[p->outbound_index - 1].stream ||
	   clib_atomic_load_acq_n (&p->sides[1].rx_state) != RX_EOF))
	clib_atomic_store_rel_n (&p->cancelled, true);
      if (up == UP_IDLE && p->outbound_index && !clib_atomic_load_acq_n (&p->cancelled))
	{
	  mihomo_sniff_t *sniff = &targets[id - 1].sniff;
	  mihomo_sniff_result_t meta;
	  if (!sniff->deadline)
	    return; /* Waiting on the owner's resolver slot. */
	  session_t *client = session_get_from_handle_if_valid (p->client);
	  if (client && client->opaque == id && !(client->flags & SESSION_F_APP_CLOSED))
	    {
	      if (mihomo_sniff_poll (sniff, client->rx_fifo, p->sides[0].rx_state != RX_OPEN,
				     &meta))
		{
		  sniff_stop (id);
		  if (meta.override_destination)
		    set_domain (id, meta.host);
		  sniff->deadline = 0;
		  decide_upstream (id, meta.host);
		}
	      return;
	    }
	  cancel_pair (id);
	}
      service_side (id, p->client, false);
    }
  if (p->state == PAIR_RELEASED && up != UP_IDLE && up != UP_DONE)
    {
      if (!p->sides[0].shutdown)
	clib_atomic_store_rel_n (&p->cancelled, true);
      if (up == UP_STREAM_OPENING && clib_atomic_load_acq_n (&p->cancelled) &&
	  clib_atomic_load_acq_n (&p->half_open) == SESSION_INVALID_HANDLE)
	{
	  dial_path_t *path = &paths[id];
	  const session_outbound_t *last = path->count ?
					     hop (path, path->count - 1) :
					     &mihomo_session_main.outbounds[p->outbound_index - 1];
	  if (last->stream->cancel_open)
	    last->stream->cancel_open (id);
	}
      wake_upstream (id);
    }
  if (clib_atomic_load_acq_n (&p->cancelled) || p->state == PAIR_RELEASED)
    set_timeout (p, ~0);

  if (p->flow_index != ~0 || p->state == PAIR_CLOSING || p->state == PAIR_ACCEPTED ||
      (up != UP_IDLE && up != UP_DONE) ||
      clib_atomic_load_acq_n (&p->half_open) != SESSION_INVALID_HANDLE)
    return;
  /* UP_IDLE never left the tuple phase. UP_DONE has no remaining consumer. */
  if (up == UP_DONE)
    {
      const mihomo_dgram_vft_t *adapter = datagram_adapter (p);
      if (adapter && adapter->release && !adapter->release (id))
	return;
      const mihomo_tcp_vft_t *tcp = tcp_adapter (p);
      if (tcp)
	tcp->release (id);
      release_payload (id, false);
      release_payload (id, true);
    }
  if (paths[id].count)
    release_path (id);
  if (!p->udp && p->outbound_index)
    {
      sniff_stop (id);
      pair_target_t *target = &targets[id - 1];
      if (target->domain_plus_one)
	pool_put_index (target_workers[mihomo_pair_owner (id)].domains,
			target->domain_plus_one - 1);
      *target = (pair_target_t){ 0 };
    }
  paths[id].activity = false;
  paths[id].probe = false;
  clib_atomic_store_rel_n (&p->upstream, UP_IDLE);
  clib_atomic_store_rel_n (&p->cancelled, false);
  release_outbound (id);
  clib_memset (&p->client, 0,
	       STRUCT_OFFSET_OF (session_pair_t, cancelled) -
		 STRUCT_OFFSET_OF (session_pair_t, client));
  vec_add1 (mihomo_session_main.workers[mihomo_pair_owner (id)].free_slots, id);
}

VLIB_NODE_FN (pair_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  ingress_worker_t *w = &mihomo_session_main.workers[vm->thread_index];
  int *cursor = (void *) node->runtime_data;
  int start = *cursor, id = start;
  u32 processed = 0;
  while (processed < MIHOMO_PAIR_BATCH &&
	 (id = clib_interrupt_get_next_and_clear (w->pending, id)) != -1)
    {
      session_pair_t *p = &pairs[id];
      session_handle_t sh = clib_atomic_load_acq_n (&p->upstream);
      if ((sh == UP_REQUEST && vm->thread_index == transport_cl_thread ()) ||
	  (sh == UP_STREAM_REQUEST && vm->thread_index == mihomo_pair_owner (id)))
	connect_upstream (id);
      else if (sh == UP_CONNECTING && vm->thread_index == transport_cl_thread () &&
	       clib_atomic_load_acq_n (&p->cancelled))
	{
	  session_handle_t ho = clib_atomic_load_acq_n (&p->half_open);
	  if (ho != SESSION_INVALID_HANDLE)
	    {
	      session_t *s = session_get_from_handle_if_valid (ho);
	      if (s && s->opaque == id && s->session_state == SESSION_STATE_CONNECTING)
		session_close (s);
	    }
	}
      else if (sh == UP_STREAM_OPENING && clib_atomic_load_acq_n (&p->cancelled) &&
	       clib_atomic_load_acq_n (&p->half_open) ==
		 session_make_handle (SESSION_INVALID_INDEX, vm->thread_index))
	{
	  clib_atomic_store_rel_n (&p->half_open, SESSION_INVALID_HANDLE);
	  service_stream (id, 0);
	}
      else if (sh < UP_DONE && session_thread_from_handle (sh) == vm->thread_index)
	{
	  if (session_index_from_handle (sh) == SESSION_INVALID_INDEX)
	    service_stream (id, 0);
	  else
	    service_side (id, sh, true);
	}
      if (mihomo_pair_owner (id) == vm->thread_index)
	service_owner (id);
      processed++;
    }
  /* Resume above this batch, then revisit lower bits set during service. */
  *cursor = id;
  if (id >= 0 || start >= 0)
    vlib_node_set_interrupt_pending (vm, node->node_index);
  return processed;
}

VLIB_REGISTER_NODE (pair_node, static) = {
  .name = "mihomo-session-pair",
  .runtime_data = &(int){ -1 },
  .runtime_data_bytes = sizeof (int),
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};

void
pair_show (vlib_main_t *vm, u32 thread)
{
  ingress_worker_t *w = &mihomo_session_main.workers[thread];
  vlib_cli_output (vm, "thread %u accepted %llu released %llu", thread,
		   pair_counters[PAIR_ACCEPTS].counters[thread][0],
		   pair_counters[PAIR_RELEASES].counters[thread][0]);
  vlib_cli_output (vm, "thread %u pairs %u blocked %llu forwarded %llu full %llu", thread,
		   PAIRS_PER_WORKER - vec_len (w->free_slots),
		   pair_counters[PAIR_BLOCKED].counters[thread][0],
		   pair_counters[PAIR_FORWARDED].counters[thread][0],
		   pair_counters[PAIR_FULL].counters[thread][0]);
}
