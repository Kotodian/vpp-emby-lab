/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_session/pair.h>
#include <vnet/sfdp/timer/timer.h>
#include <mihomo_session/sniff/sniff.h>
#include <vnet/tcp/tcp.h>
#include <vnet/udp/udp.h>
#include <vppinfra/interrupt.h>
#include <vppinfra/tw_timer_2t_2w_512sl.h>

/* Each direction has a fixed directory indexed by pair id. Only its
   producer grows the allocation, while the published length is zero. */
static u8 **payloads[2];

#define PAIR_BLOCK_SIZE (16 << 10)

enum
{
  PAIR_ACCEPTS,
  PAIR_RELEASES,
  PAIR_BLOCKED,
  PAIR_FORWARDED,
  PAIR_FULL,
};

static vlib_simple_counter_main_t pair_counters[] = {
  [PAIR_ACCEPTS] = { .stat_segment_name = "/mihomo/session/accepted" },
  [PAIR_RELEASES] = { .stat_segment_name = "/mihomo/session/released" },
  [PAIR_BLOCKED] = { .stat_segment_name = "/mihomo/session/blocked" },
  [PAIR_FORWARDED] = { .stat_segment_name = "/mihomo/session/forwarded-bytes" },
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
  RX_DATAGRAM, /* Authenticated upstream activity awaiting the SFDP owner. */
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
};

#define UP_IDLE		  SESSION_INVALID_HANDLE
#define UP_REQUEST	  (SESSION_INVALID_HANDLE - 1)
#define UP_CONNECTING	  (SESSION_INVALID_HANDLE - 2)
#define UP_STREAM_REQUEST (SESSION_INVALID_HANDLE - 3)
/* No routable handle until READY. Cancellation waits for that callback
   or a terminal event, without repeatedly waking the connect thread. */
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
      ip4_address_t src, dst;
      u16 sport, dport;
    } pending;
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

static session_pair_t *pairs;
static u32 *pair_by_flow;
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
mihomo_session_target_domain (u32 id)
{
  if (!id || id > vec_len (targets))
    return 0;
  u32 slot = targets[id - 1].domain_plus_one;
  return slot ? target_workers[mihomo_pair_owner (id)].domains[slot - 1].name : 0;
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
  for (u32 side = 0; side < 2; side++)
    vec_validate_aligned (payloads[side], n * PAIRS_PER_WORKER - 1, CLIB_CACHE_LINE_BYTES);
  vec_validate_aligned (targets, n * PAIRS_PER_WORKER - 1, CLIB_CACHE_LINE_BYTES);
  vec_validate_aligned (target_workers, n - 1, CLIB_CACHE_LINE_BYTES);
  vec_validate (pair_by_flow, sfdp_num_sessions () - 1);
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
  if (pair_by_flow[index])
    {
      /* A listener may reject a SYN before it creates the child. Retry
	 within the same SFDP lifetime without consuming another slot. */
      u32 id = pair_by_flow[index];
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
  p->client = SESSION_INVALID_HANDLE;
  clib_atomic_store_rel_n (&p->half_open, SESSION_INVALID_HANDLE);
  p->state = PAIR_RESERVED;
  pair_by_flow[index] = id;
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
  u32 id = pair_by_flow[index];
  ASSERT (id && mihomo_pair_owner (id) == vlib_get_thread_index () &&
	  pairs[id].state == PAIR_RESERVED);
  release_outbound (id);
  pairs[id].outbound_index = 0;
  pairs[id].state = PAIR_FREE;
  pair_by_flow[index] = 0;
  vec_add1 (mihomo_session_main.workers[mihomo_pair_owner (id)].free_slots, id);
}

bool
pair_bind (u32 index, session_t *s)
{
  u32 id = pair_by_flow[index];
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

static u32
flows_deleted (const u32 *indices, u32 count)
{
  mihomo_session_main_t *sm = &mihomo_session_main;
  if (!pair_by_flow)
    return count;
  for (u32 i = 0; i < count; i++)
    {
      u32 id = pair_by_flow[indices[i]];
      if (!id)
	continue;
      ASSERT (mihomo_pair_owner (id) == vlib_get_thread_index ());
      session_pair_t *p = &pairs[id];
      pair_by_flow[indices[i]] = 0;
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
  return count;
}

SFDP_REGISTER_DELETED_SESSIONS_CALLBACK (mihomo_pair) = { .fun = flows_deleted };

static void
request_upstream (u32 id)
{
  session_pair_t *p = &pairs[id];
  if (p->outbound_index)
    {
      const mihomo_stream_vft_t *stream =
	mihomo_session_main.outbounds[p->outbound_index - 1].stream;
      if (!p->udp || (stream && stream->datagram))
	{
	  p->connecting = true;
	  set_timeout (p, SFDP_TIMEOUT_INDEX (EMBRYONIC));
	}
      /* XHTTP can reuse a parent on the calling worker. Only native
	 transport connects need to be handed to the connect thread. */
      if (!p->udp && stream && stream->open)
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
  u32 id = pair_by_flow[index];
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
  int result = sm->flow_decide ?
		 sm->flow_decide (p->flow_index, host, mihomo_session_target_domain (id), &dst) :
		 -1;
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
      if (sm->flow_domain &&
	  !sm->flow_domain (sfdp_mk_flow_index (p->flow_index, SFDP_FLOW_FORWARD), mapped))
	set_domain (id, mapped);
      if (mihomo_sniff_start (&target->sniff, clib_net_to_host_u16 (p->pending.dport),
			      target->domain_plus_one != 0))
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
    case MIHOMO_STREAM_READY:
      /* Only the thread field is meaningful for a byte stream. */
      clib_atomic_store_rel_n (&p->upstream, session_make_handle (SESSION_INVALID_INDEX, thread));
      wake (mihomo_pair_owner (id), id);
      break;
    case MIHOMO_STREAM_ERROR:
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
  ip4_address_t src = p->pending.src;
  u16 sport = p->pending.sport;
  ip4_address_t dst = p->pending.dst;
  u16 dport = p->pending.dport;
  clib_memset (p->progress, 0, sizeof (p->progress));
  session_outbound_t *ob = &mihomo_session_main.outbounds[p->outbound_index - 1];
  if (clib_atomic_load_acq_n (&p->cancelled))
    {
      upstream_done (id);
      return;
    }
  const mihomo_dgram_vft_t *adapter = datagram_adapter (p);
  const mihomo_tcp_vft_t *tcp = tcp_adapter (p);
  if (!p->udp && ob->stream && ob->stream->open)
    {
      clib_atomic_store_rel_n (&p->upstream, UP_STREAM_OPENING);
      if (ob->stream->open (ob->config, id, &dst, dport, stream_notify))
	upstream_done (id);
      return;
    }
  vnet_connect_args_t a = { .app_index = mihomo_session_main.app_index,
			    .api_context = id,
			    .sep_ext = SESSION_ENDPOINT_CFG_NULL };
  a.sep.is_ip4 = 1;
  a.sep.transport_proto =
    p->udp && (!adapter || adapter->native_udp) ? TRANSPORT_PROTO_UDP : TRANSPORT_PROTO_TCP;
  clib_atomic_store_rel_n (&p->upstream, UP_CONNECTING);
  if (a.sep.transport_proto == TRANSPORT_PROTO_TCP)
    clib_atomic_store_rel_n (&p->half_open, UP_CONNECTING);
  if (adapter)
    adapter->prepare (ob->config, id, &a.sep_ext, &src, sport, &dst, dport);
  else if (tcp)
    tcp->prepare (ob->config, id, &a.sep_ext, &dst, dport);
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
  if (!id || !p->outbound_index || p->udp)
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
  return clib_mem_alloc_aligned (PAIR_BLOCK_SIZE, CLIB_CACHE_LINE_BYTES);
}

static_always_inline void
put_block (ingress_worker_t *w, u8 *data, u32 capacity)
{
  if (capacity == PAIR_BLOCK_SIZE && w->n_spare < ARRAY_LEN (w->spare))
    w->spare[w->n_spare++] = data;
  else
    clib_mem_free (data);
}

static_always_inline u8 *
ensure_payload (u32 id, bool active, u32 n)
{
  pair_progress_t *progress = &pairs[id].progress[active];
  u8 **data = &payloads[active][id - 1];
  if (PREDICT_FALSE (n > progress->capacity))
    {
      ingress_worker_t *w = &mihomo_session_main.workers[vlib_get_thread_index ()];
      if (*data)
	put_block (w, *data, progress->capacity);
      progress->capacity = max_pow2 (n);
      *data = progress->capacity == PAIR_BLOCK_SIZE ?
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

  u32 n = clib_min (available, PAIR_BLOCK_SIZE);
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
  if (svm_fifo_dequeue (rx, n, data) != n)
    {
      cancel_pair (id);
      return;
    }
  if (svm_fifo_needs_deq_ntf (rx, n))
    {
      svm_fifo_clear_deq_ntf (rx);
      if (session_program_transport_io_evt (s->handle, SESSION_IO_EVT_RX))
	{
	  cancel_pair (id);
	  return;
	}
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
      progress->offset += n;
      pair_count (PAIR_FORWARDED, n - (p->udp ? sizeof (session_dgram_hdr_t) : 0));
      if (!active)
	set_timeout (p, p->udp ? SFDP_TIMEOUT_INDEX (ESTABLISHED) :
				 SFDP_TIMEOUT_INDEX (TCP_ESTABLISHED));
      if (svm_fifo_set_event (tx) && session_program_tx_io_evt (s->handle, SESSION_IO_EVT_TX))
	{
	  svm_fifo_unset_event (tx);
	  cancel_pair (id);
	  return;
	}
      if (progress->offset < length)
	{
	  pair_count (PAIR_BLOCKED, 1);
	  svm_fifo_add_want_deq_ntf (tx, SVM_FIFO_WANT_DEQ_NOTIF);
	  return;
	}
      progress->offset = 0;
      clib_atomic_store_rel_n (&p->length[!active], 0);
      wake_peer (id, active);
    }

  finish_side (s, p, active);
}

/* As with a Session upstream, each direction has one outstanding block.
   A packet-up client FIN stops uploads. The download remains open for
   the response until the transport reports EOF or times out. */
static void
service_stream (u32 id, session_t *s)
{
  session_pair_t *p = &pairs[id];
  const mihomo_stream_vft_t *vft = mihomo_session_main.outbounds[p->outbound_index - 1].stream;
  bool cancelled = clib_atomic_load_acq_n (&p->cancelled);
  bool eof = p->sides[1].rx_state == RX_FIN;
  if (!s && eof)
    {
      if (!cancelled && clib_atomic_load_acq_n (&p->length[1]))
	return;
      clib_atomic_store_rel_n (&p->sides[1].rx_state, RX_EOF);
      upstream_done (id);
      return;
    }
  if (cancelled)
    goto close;

  u32 length = clib_atomic_load_acq_n (&p->length[0]);
  if (s && !length && !p->sides[1].shutdown && vft->tcp->write (id, s, 0, 0) < 0)
    goto close;
  if (length)
    {
      pair_progress_t *progress = &p->progress[0];
      const u8 *src = payloads[0][id - 1] + progress->offset;
      u32 remaining = length - progress->offset;
      int n = s ? vft->tcp->write (id, s, src, remaining) : vft->write (id, src, remaining);
      if (n < 0)
	goto close;
      progress->offset += n;
      pair_count (PAIR_FORWARDED, n);
      if (progress->offset == length)
	{
	  progress->offset = 0;
	  clib_atomic_store_rel_n (&p->length[0], 0);
	  wake (mihomo_pair_owner (id), id);
	}
      else
	pair_count (PAIR_BLOCKED, 1);
    }
  if (p->sides[1].rx_state != RX_EOF && !clib_atomic_load_acq_n (&p->length[1]))
    {
      u8 *data = ensure_payload (id, true, PAIR_BLOCK_SIZE);
      int n = s ? vft->tcp->read (id, s, data, PAIR_BLOCK_SIZE, eof) :
		  vft->read (id, data, PAIR_BLOCK_SIZE);
      if (n <= 0)
	{
	  ingress_worker_t *w = &mihomo_session_main.workers[vlib_get_thread_index ()];
	  put_block (w, data, p->progress[1].capacity);
	  payloads[1][id - 1] = 0;
	  p->progress[1].capacity = 0;
	}
      if (n < 0)
	goto close;
      if (n)
	{
	  clib_atomic_store_rel_n (&p->length[1], n);
	  wake (mihomo_pair_owner (id), id);
	}
      else if (s && eof)
	{
	  clib_atomic_store_rel_n (&p->sides[1].rx_state, RX_EOF);
	  wake_peer (id, true);
	}
    }
  if (s)
    finish_side (s, p, true);
  return;
close:
  if (s)
    {
      cancel_pair (id);
      return;
    }
  vft->close (id);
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
  if (adapter)
    {
      u32 length = clib_atomic_load_acq_n (&p->length[0]);
      u32 header = sizeof (session_dgram_hdr_t);
      const u8 *data = length ? payloads[0][id - 1] + header : 0;
      bool activity = false;
      int rv = adapter->service (id, s, data, length ? length - header : 0, &activity);
      if (activity)
	{
	  clib_atomic_store_rel_n (&p->sides[1].rx_state, RX_DATAGRAM);
	  wake (mihomo_pair_owner (id), id);
	}
      if (rv < 0)
	cancel_pair (id);
      else if (length && rv)
	{
	  pair_count (PAIR_FORWARDED, length - header);
	  clib_atomic_store_rel_n (&p->length[0], 0);
	  wake (mihomo_pair_owner (id), id);
	}
      else if (length)
	pair_count (PAIR_BLOCKED, 1);
      return;
    }
  if (active && tcp_adapter (p))
    {
      service_stream (id, s);
      return;
    }
  read_block (s, id, active);
  write_block (s, id, active);
}

static void
service_owner (u32 id)
{
  session_pair_t *p = &pairs[id];
  if (p->state == PAIR_FREE)
    return;
  session_handle_t up = clib_atomic_load_acq_n (&p->upstream);
  if (p->state == PAIR_ACCEPTED)
    {
      if (p->udp && clib_atomic_load_acq_n (&p->sides[1].rx_state) == RX_DATAGRAM)
	{
	  clib_atomic_store_rel_n (&p->sides[1].rx_state, RX_OPEN);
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
      wake_upstream (id);
    }
  if (clib_atomic_load_acq_n (&p->cancelled) || p->state == PAIR_RELEASED)
    set_timeout (p, ~0);

  if (p->flow_index != ~0 || p->state == PAIR_CLOSING || p->state == PAIR_ACCEPTED ||
      (up != UP_IDLE && up != UP_DONE) ||
      clib_atomic_load_acq_n (&p->half_open) != SESSION_INVALID_HANDLE)
    return;
  /* UP_IDLE never left the tuple phase. UP_DONE has no remaining consumer. */
  const mihomo_dgram_vft_t *adapter = datagram_adapter (p);
  if (up == UP_DONE && adapter && !adapter->release (id))
    return;
  if (up == UP_DONE && tcp_adapter (p))
    tcp_adapter (p)->release (id);
  if (up == UP_DONE)
    for (int i = 0; i < 2; i++)
      if (payloads[i][id - 1])
	{
	  put_block (&mihomo_session_main.workers[mihomo_pair_owner (id)], payloads[i][id - 1],
		     p->progress[i].capacity);
	  payloads[i][id - 1] = 0;
	}
  if (!p->udp && p->outbound_index)
    {
      sniff_stop (id);
      pair_target_t *target = &targets[id - 1];
      if (target->domain_plus_one)
	pool_put_index (target_workers[mihomo_pair_owner (id)].domains,
			target->domain_plus_one - 1);
      *target = (pair_target_t){ 0 };
    }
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
