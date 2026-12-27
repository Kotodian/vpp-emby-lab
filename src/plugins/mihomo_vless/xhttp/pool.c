/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_vless/xhttp/internal.h>
#include <mihomo_vless/xhttp/cancel.h>
#include <vppinfra/interrupt.h>
#include <vppinfra/random.h>

xh_worker_t *xh_workers;
static u32 app_index;

xh_dial_t *xh_dials;
u32 xh_connecting;
xh_counters_t xh_counters;
static vlib_node_registration_t xh_owner_node;

void
xh_drop (session_handle_t handle)
{
  if (handle == SESSION_INVALID_HANDLE)
    return;
  session_t *s = session_get_from_handle_if_valid (handle);
  if (!s)
    return;
  s->opaque = ~0;
  /* An unfinished HTTP/2 client response may wait indefinitely on
   * graceful close. Abort just that child, keeping its siblings usable. */
  if ((s->flags & SESSION_F_STREAM) && s->session_state == SESSION_STATE_READY)
    {
      session_reset (s);
      return;
    }
  vnet_disconnect_args_t a = { .handle = handle, .app_index = app_index };
  vnet_disconnect_session (&a);
}

int
xh_child (xh_flow_t *f, xh_stream_t *stream)
{
  xh_worker_t *w = xh_worker ();
  xh_parent_t *p = xh_parent_get (w, f->parent_index);
  if (!p || p->closing || p->session == SESSION_INVALID_HANDLE)
    return SESSION_E_INVALID;
  u32 context = 2 * (f - w->flows) + (stream == &f->post);
  vnet_connect_args_t a = { .app_index = app_index, .api_context = context };
  a.sep_ext.parent_handle = p->session;
  a.sep_ext.transport_proto = TRANSPORT_PROTO_HTTP;
  int rv = vnet_connect_stream (&a);
  if (!rv)
    *stream = (xh_stream_t){ .session = a.sh };
  return rv;
}

static inline void
count_terminal (mihomo_xhttp_event_t event)
{
  if (event == XHTTP_FAILED)
    xh_count (&xh_counters.failed);
  else if (event == XHTTP_TIMEOUT)
    xh_count (&xh_counters.timed_out);
}

/* Detach before Session can call back during a close. A partial open
 * has no member bit or stream credits yet, but may already be armed. */
static void
discard_flow (xh_flow_t *f)
{
  xh_worker_t *w = xh_worker ();
  u32 slot = f - w->flows;
  u64 bit = 1ULL << slot;
  ASSERT (!(w->free_flows & bit));
  w->armed &= ~bit;
  f->notify = 0;
  f->parent_index = SESSION_INVALID_INDEX;
  xh_drop (f->post.session);
  xh_drop (f->get.session);
  vec_free (f->target);
  vec_free (f->query);
  vec_free (f->pending);
  w->free_flows |= bit;
}

void
xh_release (xh_flow_t *f, mihomo_xhttp_event_t event)
{
  xh_worker_t *w = xh_worker ();
  mihomo_xhttp_notify_t notify = f->notify;
  bool cancelled = f->cancelled, probe = f->probe;
  if (!f->notify)
    return;
  u64 cookie = f->cookie, handle = f->handle;
  xh_parent_t *p = xh_parent_get (w, f->parent_index);
  u64 bit = 1ULL << (f - w->flows);
  bool member = p && (p->members & bit);
  if (member)
    {
      p->members &= ~bit;
      if (!p->members)
	{
	  if (event != XHTTP_EOF)
	    xh_parent_closed (p);
	  clib_atomic_store_rel_n (&p->idle_ms, (u64) (xh_now () * 1000));
	}
    }
  discard_flow (f);
  if (member && clib_atomic_fetch_sub_rel (&p->count, 1) == 1)
    xh_signal_manager ();
  vlib_decrement_simple_counter (&xh_counters.streams, vlib_get_thread_index (), 0, 2);
  if (cancelled)
    {
      if (probe)
	notify (cookie, handle, XHTTP_FAILED);
      return;
    }
  count_terminal (event);
  notify (cookie, handle, event);
}

static int
start_flow (u32 parent_index, const xh_dial_t *r)
{
  xh_worker_t *w = xh_worker ();
  xh_parent_t *p = xh_parent_get (w, parent_index);
  if (!p)
    return SESSION_E_INVALID;
  if (!w->free_flows)
    {
      xh_count (&xh_counters.allocation_failures);
      return SESSION_E_ALLOC;
    }

  u32 slot = count_trailing_zeros (w->free_flows);
  w->free_flows &= ~(1ULL << slot);
  xh_flow_t *f = &w->flows[slot];
  *f = (xh_flow_t){ .parent_index = parent_index,
		    .get.session = SESSION_INVALID_HANDLE,
		    .post.session = SESSION_INVALID_HANDLE,
		    .notify = r->notify,
		    .cookie = r->cookie,
		    .probe = r->probe,
		    .opened = xh_now () };
  f->activity = f->opened;
  int rv;
  f->base_len = r->base_len;
  vec_add (f->target, (u8 *) r->target, r->target_len);
  if (r->query_offset)
    {
      const char *query = r->endpoint.path + r->query_offset - 1;
      vec_add (f->query, (u8 *) query, strlen (query));
    }

  /* Reserve both slots before emitting GET. Otherwise long downloads
   * could occupy every peer slot and permanently starve uploads. */
  if ((rv = xh_child (f, &f->get)) || (rv = xh_child (f, &f->post)) || (rv = xh_request (f, false)))
    goto fail;
  f->handle = f->get.session;
  p->members |= 1ULL << slot;
  clib_atomic_fetch_add_rel (&p->count, 1);
  vlib_increment_simple_counter (&xh_counters.streams, vlib_get_thread_index (), 0, 2);
  xh_peak (&xh_counters.peak_streams, xh_counters.streams.counters[vlib_get_thread_index ()][0]);
  if (r->probe)
    f->notify (f->cookie, f->handle, XHTTP_BOUND);
  xh_arm (f, 1);
  return 0;
fail:
  discard_flow (f);
  xh_count (&xh_counters.allocation_failures);
  return rv;
}

void
xh_parent_closed (xh_parent_t *p)
{
  if (p->closing)
    return;
  p->closing = true;
  clib_atomic_cmp_and_swap (&p->state, XH_LIVE, XH_CLOSING);
  u32 slot;
  foreach_set_bit_index (slot, p->members)
    xh_arm (&xh_worker ()->flows[slot], 1);
  xh_signal_manager ();
}

static void
retire (xh_parent_t *p)
{
  ASSERT (!p->members);
  xh_drop (p->session);
  p->session = SESSION_INVALID_HANDLE;
  p->closing = false;
  vlib_decrement_simple_counter (&xh_counters.parents, vlib_get_thread_index (), 0, 1);
  clib_atomic_store_rel_n (&p->state, XH_FREE);
}

static void
finish_open (u32 id, mihomo_xhttp_event_t event)
{
  xh_dial_t *d = &xh_dials[id];
  u32 *state = xh_dial_state (id);
  mihomo_xhttp_notify_t notify = d->notify;
  u64 cookie = d->cookie;
  bool cancelled = d->cancelled;
  if (!d->probe && event == XHTTP_LOCAL_ERROR)
    event = XHTTP_FAILED;
  if (clib_atomic_load_relax_n (state) == XH_CONNECTING)
    clib_atomic_fetch_sub_rel (&xh_connecting, 1);
  d->parent_index = SESSION_INVALID_INDEX;
  clib_atomic_store_rel_n (state, XH_UNUSED);
  clib_atomic_fetch_or (&xh_workers[id / XH_FLOWS].free_dials, 1ULL << (id % XH_FLOWS));
  if (cancelled)
    {
      notify (cookie, SESSION_INVALID_HANDLE, XHTTP_FAILED);
      return;
    }
  if (event == XHTTP_READY)
    return;
  count_terminal (event);
  notify (cookie, ~0ULL, event);
}

static mihomo_xhttp_event_t
xh_open_error (int rv)
{
  return mihomo_session_resource_error (rv) ? XHTTP_LOCAL_ERROR : XHTTP_FAILED;
}

static int
connected (u32 app, u32 id, session_t *s, session_error_t error)
{
  xh_worker_t *w = xh_worker ();
  xh_dial_t *d = id < vec_len (xh_dials) ? &xh_dials[id] : 0;
  /* A cancelled dial is pinned until this queue's acknowledgement. */
  if (PREDICT_FALSE (!d || clib_atomic_load_acq_n (xh_dial_state (id)) != XH_CONNECTING ||
		     d->cancelled))
    {
      if (!error && s)
	xh_drop (session_handle (s));
      return 0;
    }
  bool timeout =
    error == SESSION_E_TIMEDOUT || session_connect_remaining_ms (d->deadline, xh_now ()) <= 0;
  if (timeout || error || !s || http_session_get_version (s) != HTTP_VERSION_2)
    {
      if (!error && s)
	xh_drop (session_handle (s));
      finish_open (id, timeout ? XHTTP_TIMEOUT : xh_open_error (error));
      return 0;
    }

  /* The RX thread becomes known only at completion. Bind its local
   * Session slot before publishing the immutable endpoint to main. */
  u32 parent_index;
  xh_parent_t *p;
  for (parent_index = 0; parent_index < XH_PARENTS; parent_index++)
    {
      p = xh_parent_get (w, parent_index);
      if (clib_atomic_load_acq_n (&p->state) == XH_FREE)
	break;
    }
  if (parent_index == XH_PARENTS)
    {
      xh_count (&xh_counters.allocation_failures);
      xh_drop (session_handle (s));
      finish_open (id, XHTTP_LOCAL_ERROR);
      return 0;
    }
  p->session = session_handle (s);
  xh_origin_t *origin = &w->origins[parent_index];
  origin->ip = d->endpoint.ip.ip4;
  origin->port = d->endpoint.port;
  clib_memcpy_fast (origin->hostname, d->endpoint.hostname, sizeof (origin->hostname));
  s->opaque = XH_PARENT_BIT | parent_index;
  vlib_increment_simple_counter (&xh_counters.parents, vlib_get_thread_index (), 0, 1);
  xh_peak (&xh_counters.peak_parents, xh_counters.parents.counters[vlib_get_thread_index ()][0]);
  int rv = start_flow (parent_index, d);
  if (rv)
    {
      retire (p);
      finish_open (id, xh_open_error (rv));
      return 0;
    }
  clib_atomic_store_rel_n (&p->state, XH_LIVE);
  finish_open (id, XHTTP_READY);
  xh_signal_manager ();
  return 0;
}

static void
dial (u32 id)
{
  xh_dial_t *d = &xh_dials[id];
  if (clib_atomic_load_acq_n (xh_dial_state (id)) != XH_CONNECTING)
    return;
  if (d->cancelled)
    {
      finish_open (id, XHTTP_READY);
      return;
    }
  if (session_connect_remaining_ms (d->deadline, xh_now ()) <= 0)
    {
      finish_open (id, XHTTP_TIMEOUT);
      return;
    }
  const mihomo_xhttp_endpoint_t *ep = &d->endpoint;
  bool probe = d->probe;
  vnet_connect_args_t a = { .app_index = app_index,
			    .api_context = id,
			    .sep_ext = SESSION_ENDPOINT_CFG_NULL };
  a.sep.ip = ep->ip;
  a.sep.is_ip4 = ep->is_ip4;
  a.sep.port = ep->port;
  a.sep.transport_proto = TRANSPORT_PROTO_HTTP;
  a.sep_ext.flags = SESSION_ENDPT_CFG_F_SECURE;
  transport_endpt_ext_cfg_t *ext = session_endpoint_add_ext_cfg (
    &a.sep_ext, TRANSPORT_ENDPT_EXT_CFG_CRYPTO, sizeof (transport_endpt_crypto_cfg_t));
  transport_endpt_crypto_cfg_t *c = &ext->crypto;
  c->crypto_engine = CRYPTO_ENGINE_OPENSSL;
  /* Zero selects the configured OpenSSL CA store and no client key. */
  c->tls_profile_index = ~0;
  c->verify_cfg = TLS_VERIFY_F_PEER | TLS_VERIFY_F_HOSTNAME | TLS_VERIFY_F_HOSTNAME_STRICT;
  c->alpn_protos[0] = TLS_ALPN_PROTO_HTTP_2;
  clib_memcpy_fast (c->hostname, ep->hostname, strlen (ep->hostname) + 1);
  ext = session_endpoint_add_ext_cfg (&a.sep_ext, TRANSPORT_ENDPT_EXT_CFG_CONNECT_DEADLINE,
				      sizeof (u32));
  ext->opaque = d->deadline;
  a.sep.transport_flags |= TRANSPORT_CFG_F_BOUNDED_CONNECT;
  int rv = vnet_connect (&a);
  session_endpoint_free_ext_cfgs (&a.sep_ext);
  if (rv)
    finish_open (id, xh_open_error (rv));
  else if (probe)
    d->half_open = a.sh;
}

void
xh_dispatch (u32 owner, u32 id)
{
  clib_atomic_fence_rel ();
  clib_interrupt_set_atomic (xh_workers[owner].commands, id);
  clib_atomic_fence_rel ();
  vlib_node_set_interrupt_pending (vlib_get_main_by_index (owner), xh_owner_node.index);
}

static void
open_reserved (u32 id)
{
  xh_dial_t *d = &xh_dials[id];
  xh_parent_t *p = xh_parent_get (xh_worker (), d->parent_index);
  if (d->cancelled)
    {
      if (p)
	clib_atomic_fetch_sub_rel (&p->reservations, 1);
      finish_open (id, XHTTP_READY);
      xh_signal_manager ();
      return;
    }
  if (!p)
    {
      xh_count (&xh_counters.allocation_failures);
      finish_open (id, XHTTP_LOCAL_ERROR);
      return;
    }
  int rv = p->closing ? SESSION_E_MAX_STREAMS_HIT : start_flow (d->parent_index, d);
  clib_atomic_fetch_sub_rel (&p->reservations, 1);
  if (rv == SESSION_E_MAX_STREAMS_HIT)
    {
      clib_atomic_store_rel_n (xh_dial_state (id), XH_RETRY);
      clib_atomic_fetch_or (&xh_worker ()->pending_dials, 1ULL << (id % XH_FLOWS));
      xh_signal_manager ();
      return;
    }
  if (rv)
    xh_signal_manager ();
  else
    xh_count (&xh_counters.reused);
  finish_open (id, rv ? xh_open_error (rv) : XHTTP_READY);
}

VLIB_NODE_FN (xh_owner_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  xh_worker_t *w = xh_worker ();
  int start = w->last_command, id = start;
  u32 processed = 0;
  while (processed < XH_BATCH && (id = clib_interrupt_get_next_and_clear (w->commands, id)) != -1)
    {
      if (id >= XH_DIAL_CMD)
	{
	  ASSERT (session_vlib_thread_is_cl_thread ());
	  dial (id - XH_DIAL_CMD);
	}
      else if (id >= XH_RETIRE_CMD)
	{
	  xh_parent_t *p = xh_parent_get (w, id - XH_RETIRE_CMD);
	  if (clib_atomic_load_acq_n (&p->state) == XH_RETIRING)
	    retire (p);
	}
      else if (clib_atomic_load_acq_n (&w->dial_state[id]) == XH_RESERVED)
	open_reserved (vm->thread_index * XH_FLOWS + id);
      processed++;
    }
  /* Continue past the last batch before wrapping to lower numbered work. */
  w->last_command = id;
  if (id >= 0 || start >= 0)
    vlib_node_set_interrupt_pending (vm, node->node_index);
  return processed;
}

VLIB_REGISTER_NODE (xh_owner_node, static) = {
  .name = "mihomo-xhttp-owner",
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};

int
xh_probe_open (const mihomo_xhttp_endpoint_t *ep, u64 cookie, mihomo_xhttp_notify_t notify,
	       u32 deadline, u32 *dial_id)
{
  if (!xh_workers || !ep || !notify || !ep->port || !ep->is_ip4 || !ep->ip.ip4.as_u32 ||
      ip4_address_is_multicast (&ep->ip.ip4) || ip4_address_is_global_broadcast (&ep->ip.ip4) ||
      !ep->hostname[0] || !memchr (ep->hostname, 0, sizeof (ep->hostname)) ||
      !memchr (ep->path, 0, sizeof (ep->path)) || strpbrk (ep->path, "# \r\n\t") ||
      strpbrk (ep->hostname, "/?# \r\n\t"))
    return SESSION_E_INVALID;
  xh_worker_t *w = xh_worker ();
  u32 base = vlib_get_thread_index () * XH_FLOWS;
  u64 available = clib_atomic_load_acq_n (&w->free_dials);
  if (!available)
    {
      xh_count (&xh_counters.allocation_failures);
      return SESSION_E_ALLOC;
    }
  u32 i = count_trailing_zeros (available);
  u64 bit = 1ULL << i;
  clib_atomic_fetch_and (&w->free_dials, ~bit);
  xh_dial_t *d = &xh_dials[base + i];
  if (dial_id)
    *dial_id = base + i;
  d->probe = dial_id != 0;
  d->deadline = deadline;
  d->cancelled = false;
  /* Probe requests originate on CL, which also records the half-open
     before this allocator can reuse the slot. */
  ASSERT (!d->probe || session_vlib_thread_is_cl_thread ());
  d->half_open = SESSION_INVALID_HANDLE;
  d->pending_acks = 0;
  d->endpoint = *ep;
  d->cookie = cookie;
  d->notify = notify;
  clib_atomic_store_rel_n (&w->dial_state[i], XH_NEW);
  clib_atomic_fetch_or (&w->pending_dials, bit);
  xh_signal_manager ();
  return 0;
}

int
mihomo_xhttp_open (const mihomo_xhttp_endpoint_t *ep, u64 cookie, mihomo_xhttp_notify_t notify)
{
  return xh_probe_open (ep, cookie, notify, 0, 0);
}

static void
dial_drained (session_t *arg)
{
  u32 id = pointer_to_uword (arg);
  if (clib_atomic_fetch_sub (&xh_dials[id].pending_acks, 1) == 1)
    finish_open (id, XHTTP_FAILED);
}

void
xh_probe_cancel (u32 id, u64 cookie, session_handle_t handle)
{
  if (handle != SESSION_INVALID_HANDLE)
    {
      /* A cleaned-up GET can already belong to another flow. Its former
	 owner still sends the terminal event through xh_release. */
      xh_flow_t *f = xh_lookup (handle);
      if (f && f->probe && f->cookie == cookie)
	mihomo_xhttp_close (handle);
      return;
    }
  ASSERT (!vlib_get_thread_index () &&
	  (!vlib_num_workers () || vlib_worker_thread_barrier_held ()));
  if (id >= vec_len (xh_dials))
    return;
  xh_dial_t *d = &xh_dials[id];
  u32 state = clib_atomic_load_acq_n (xh_dial_state (id));
  if (state == XH_UNUSED || !d->probe || d->cookie != cookie || d->cancelled)
    return;
  d->cancelled = true;
  /* Queued commands keep their credit until consumed by the owner. */
  if (state != XH_CONNECTING || d->half_open == SESSION_INVALID_HANDLE)
    return;
  d->pending_acks = mihomo_http_cancel_connect (app_index, d->half_open, id, dial_drained);
  if (!d->pending_acks)
    finish_open (id, XHTTP_FAILED);
}

static int
reject_accept (session_t *s)
{
  return -1;
}

static int
segment_event (u32 app, u64 handle)
{
  return 0;
}

static session_cb_vft_t callbacks = {
  .session_accept_callback = reject_accept,
  .add_segment_callback = segment_event,
  .del_segment_callback = segment_event,
  .session_connected_callback = connected,
  .session_disconnect_callback = xh_disconnect,
  .session_reset_callback = xh_reset,
  .session_cleanup_callback = xh_cleanup,
  .builtin_app_rx_callback = xh_rx,
};

int
mihomo_xhttp_attach (void)
{
  if (xh_workers)
    return 0;
  if (!session_main_is_enabled () || !vlib_thread_is_main_w_barrier ())
    return SESSION_E_INVALID;
  transport_client_capacity_t capacity = {
    .connections = XH_PARENTS,
    .half_opens = XH_FLOWS,
    .streams = 2 * XH_FLOWS + XH_BATCH,
    .crypto_engine = CRYPTO_ENGINE_OPENSSL,
  };
  int rv = transport_reserve_client (TRANSPORT_PROTO_HTTP, &capacity);
  if (rv)
    return rv;
  u32 pairs = (2 * XH_FLOWS + XH_PARENTS + XH_BATCH) * clib_max (vlib_num_workers (), 1);
  u64 options[APP_OPTIONS_N_OPTIONS] = {
    [APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN,
    [APP_OPTIONS_SEGMENT_SIZE] = (u64) pairs * (2 * XH_FIFO + 4096) + (2 << 20),
    [APP_OPTIONS_PREALLOC_FIFO_PAIRS] = pairs,
    [APP_OPTIONS_RX_FIFO_SIZE] = XH_FIFO,
    [APP_OPTIONS_TX_FIFO_SIZE] = XH_FIFO,
    [APP_OPTIONS_TLS_ENGINE] = CRYPTO_ENGINE_OPENSSL,
  };
  vnet_app_attach_args_t a = { .api_client_index = ~0,
			       .name = format (0, "mihomo-xhttp"),
			       .session_cb_vft = &callbacks,
			       .options = options };
  rv = vnet_application_attach (&a);
  vec_free (a.name);
  if (rv)
    return rv;
  app_index = a.app_index;
#define _(metric)                                                                                  \
  xh_counters.metric.stat_segment_name = "/mihomo/xhttp/" #metric;                                 \
  vlib_validate_simple_counter (&xh_counters.metric, 0);
  foreach_xh_counter;
#undef _

  vec_validate_aligned (xh_dials, vlib_get_n_threads () * XH_FLOWS - 1, CLIB_CACHE_LINE_BYTES);
  vec_validate_aligned (xh_workers, vlib_get_n_threads () - 1, CLIB_CACHE_LINE_BYTES);
  xh_worker_t *w;
  vec_foreach (w, xh_workers)
    {
      u32 n_dials = w - xh_workers == transport_cl_thread () ? vec_len (xh_dials) : 0;
      w->free_flows = w->free_dials = ~0ULL;
      w->next_timeout = CLIB_F64_MAX;
      w->last_command = -1;
      clib_interrupt_init (&w->commands, XH_DIAL_CMD + n_dials);
      w->padding_seed = random_default_seed () ^ (w - xh_workers);
      vlib_set_simple_counter (&xh_counters.max_parents, w - xh_workers, 0, XH_PARENTS);
      vlib_set_simple_counter (&xh_counters.max_streams, w - xh_workers, 0, 2 * XH_FLOWS);
      for (u32 i = 0; i < XH_PARENTS; i++)
	xh_parent_get (w, i)->session = SESSION_INVALID_HANDLE;
      for (u32 i = 0; i < XH_FLOWS; i++)
	w->flows[i].parent_index = SESSION_INVALID_INDEX;
    }
  return 0;
}

void
mihomo_xhttp_close (u64 handle)
{
  xh_flow_t *f = xh_lookup (handle);
  if (f)
    {
      f->cancelled = true;
      xh_arm (f, 1);
    }
}
