/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_xhttp/internal.h>
#include <vnet/tcp/tcp.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <vppinfra/interrupt.h>
#include <vppinfra/random.h>

xh_worker_t *xh_workers;
static u32 app_index;

xh_dial_t *xh_dials;
u32 xh_connecting;
typedef bool (*reserve_fn_t) (u32, u32);
static reserve_fn_t reserve_http, reserve_tls;
static vlib_node_registration_t xh_owner_node;
static void *dial_pending;
static vlib_node_registration_t xh_connect_node;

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
  u32 thread = vlib_get_thread_index ();
  if (pool_needs_realloc (session_main_get_worker (thread)->sessions) || !reserve_http (thread, 1))
    return SESSION_E_ALLOC;
  u32 context = 2 * (f - xh_worker ()->flows) + (stream == &f->post);
  vnet_connect_args_t a = { .app_index = app_index, .api_context = context };
  a.sep_ext.parent_handle = f->parent->session;
  a.sep_ext.transport_proto = TRANSPORT_PROTO_HTTP;
  int rv = vnet_connect_stream (&a);
  if (!rv)
    *stream = (xh_stream_t){ .session = a.sh };
  return rv;
}

void
xh_release (xh_flow_t *f, mihomo_xhttp_event_t event)
{
  xh_worker_t *w = xh_worker ();
  mihomo_xhttp_notify_t notify = f->notify;
  if (f->timer != ~0U)
    tw_timer_stop_2t_1w_2048sl (&w->wheel, f->timer);
  u32 slot = f - w->flows;
  w->armed &= ~(1ULL << slot);
  w->pending &= ~(1ULL << slot);
  clib_atomic_store_rel_n (&w->watches[slot].activity, 0);
  clib_atomic_store_rel_n (&w->watches[slot].request, 0);
  f->notify = 0;
  xh_parent_t *p = f->parent;
  p->members &= ~(1ULL << slot);
  if (event != XHTTP_EOF && !p->members)
    xh_parent_closed (p);
  xh_drop (f->post.session);
  xh_drop (f->get.session);
  vec_free (f->target);
  vec_free (f->query);
  vec_free (f->pending);
  w->stats.streams -= 2;
  if (!p->members)
    clib_atomic_store_rel_n (&p->idle_ms, (u64) (xh_now () * 1000));
  clib_atomic_fetch_sub_rel (&p->count, 1);
  if (f->cancelled)
    return;
  w->stats.failed += event == XHTTP_FAILED;
  w->stats.timed_out += event == XHTTP_TIMEOUT;
  notify (f->cookie, f->handle, event);
}

static int
start_flow (xh_parent_t *p, const xh_open_t *r)
{
  xh_worker_t *w = xh_worker ();
  xh_flow_t *f;
  for (f = w->flows; f < w->flows + XH_FLOWS && f->notify; f++)
    ;
  if (f == w->flows + XH_FLOWS)
    {
      w->stats.allocation_failures++;
      return SESSION_E_ALLOC;
    }

  *f = (xh_flow_t){ .parent = p,
		    .get.session = SESSION_INVALID_HANDLE,
		    .post.session = SESSION_INVALID_HANDLE,
		    .notify = r->notify,
		    .cookie = r->cookie,
		    .timer = ~0,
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
  p->members |= 1ULL << (f - w->flows);
  clib_atomic_fetch_add_rel (&p->count, 1);
  w->stats.streams += 2;
  w->stats.peak_streams = clib_max (w->stats.streams, w->stats.peak_streams);
  xh_arm (f, 1);
  return 0;
fail:
  xh_drop (f->post.session);
  xh_drop (f->get.session);
  vec_free (f->target);
  vec_free (f->query);
  f->notify = 0;
  w->stats.allocation_failures++;
  return rv;
}

void
xh_parent_closed (xh_parent_t *p)
{
  if (p->closing)
    return;
  p->closing = true;
  clib_atomic_cmp_and_swap (&p->state, XH_LIVE, XH_CLOSING);
  for (u64 bits = p->members; bits; bits &= bits - 1)
    xh_arm (&xh_worker ()->flows[count_trailing_zeros (bits)], 1);
  xh_signal_manager ();
}

static void
retire (xh_parent_t *p)
{
  ASSERT (!p->members);
  xh_drop (p->session);
  p->session = SESSION_INVALID_HANDLE;
  p->closing = false;
  xh_worker ()->stats.parents--;
  clib_atomic_store_rel_n (&p->state, XH_FREE);
}

static void
finish_open (xh_dial_t *d, mihomo_xhttp_event_t event)
{
  mihomo_xhttp_notify_t notify = d->request.notify;
  u64 cookie = d->request.cookie;
  if (clib_atomic_load_relax_n (&d->state) == XH_CONNECTING)
    clib_atomic_fetch_sub_rel (&xh_connecting, 1);
  clib_atomic_store_rel_n (&d->state, XH_UNUSED);
  if (event == XHTTP_READY)
    return;
  xh_worker ()->stats.failed += event == XHTTP_FAILED;
  xh_worker ()->stats.timed_out += event == XHTTP_TIMEOUT;
  notify (cookie, ~0ULL, event);
}

static int
connected (u32 app, u32 id, session_t *s, session_error_t error)
{
  xh_worker_t *w = xh_worker ();
  xh_dial_t *d = vec_elt_at_index (xh_dials, id);
  if (PREDICT_FALSE (clib_atomic_load_acq_n (&d->state) != XH_CONNECTING))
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
      finish_open (d, timeout ? XHTTP_TIMEOUT : XHTTP_FAILED);
      return 0;
    }

  /* The RX thread becomes known only at completion. Bind its local
   * Session slot before publishing the immutable endpoint to main. */
  xh_parent_t *p;
  for (p = w->parents; p < w->parents + XH_PARENTS; p++)
    if (clib_atomic_load_acq_n (&p->state) == XH_FREE)
      break;
  if (p == w->parents + XH_PARENTS)
    {
      w->stats.allocation_failures++;
      xh_drop (session_handle (s));
      finish_open (d, XHTTP_FAILED);
      return 0;
    }
  p->session = session_handle (s);
  p->endpoint = d->request.endpoint;
  s->opaque = XH_PARENT_BIT | (p - w->parents);
  w->stats.parents++;
  w->stats.peak_parents = clib_max (w->stats.parents, w->stats.peak_parents);
  if (start_flow (p, &d->request))
    {
      retire (p);
      finish_open (d, XHTTP_FAILED);
      return 0;
    }
  clib_atomic_store_rel_n (&p->state, XH_LIVE);
  finish_open (d, XHTTP_READY);
  xh_signal_manager ();
  return 0;
}

static void
dial (u32 id)
{
  xh_dial_t *d = &xh_dials[id];
  if (clib_atomic_load_acq_n (&d->state) != XH_CONNECTING)
    return;
  if (session_connect_remaining_ms (d->deadline, xh_now ()) <= 0)
    {
      finish_open (d, XHTTP_TIMEOUT);
      return;
    }
  u32 thread = vlib_get_thread_index ();
  if (pool_free_elts (session_main_get_worker (thread)->sessions) <
	POOL_REALLOC_SAFE_ELT_THRESH + 3 ||
      pool_needs_realloc (tcp_get_worker (thread)->connections) ||
      !transport_reserve_local_endpoints (1) || !reserve_http (thread, 1) ||
      !reserve_tls (thread, 1))
    {
      xh_worker ()->stats.allocation_failures++;
      finish_open (d, XHTTP_FAILED);
      return;
    }
  const mihomo_xhttp_endpoint_t *ep = &d->request.endpoint;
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
    finish_open (d, XHTTP_FAILED);
}

void
xh_schedule_dial (u32 id)
{
  clib_atomic_fence_rel ();
  clib_interrupt_set_atomic (dial_pending, id);
  clib_atomic_fence_rel ();
  vlib_node_set_interrupt_pending (vlib_get_main_by_index (transport_cl_thread ()),
				   xh_connect_node.index);
}

VLIB_NODE_FN (xh_connect_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  int id = -1;
  u32 processed = 0;
  while (processed < XH_BATCH && (id = clib_interrupt_get_next_and_clear (dial_pending, id)) != -1)
    {
      dial (id);
      processed++;
    }
  if (processed == XH_BATCH)
    vlib_node_set_interrupt_pending (vm, node->node_index);
  return processed;
}

VLIB_REGISTER_NODE (xh_connect_node, static) = {
  .name = "mihomo-xhttp-connect",
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};

void
xh_dispatch (u32 owner, u32 id)
{
  clib_atomic_fence_rel ();
  clib_interrupt_set_atomic (xh_workers[owner].commands, id);
  clib_atomic_fence_rel ();
  vlib_node_set_interrupt_pending (vlib_get_main_by_index (owner), xh_owner_node.index);
}

static void
open_reserved (xh_dial_t *d)
{
  xh_worker_t *w = xh_worker ();
  if (d->parent == XH_PARENTS)
    {
      w->stats.allocation_failures++;
      finish_open (d, XHTTP_FAILED);
      return;
    }
  xh_parent_t *p = &w->parents[d->parent];
  int rv = p->closing ? SESSION_E_MAX_STREAMS_HIT : start_flow (p, &d->request);
  clib_atomic_fetch_sub_rel (&p->reservations, 1);
  if (rv == SESSION_E_MAX_STREAMS_HIT)
    {
      clib_atomic_store_rel_n (&d->state, XH_RETRY);
      xh_signal_manager ();
      return;
    }
  w->stats.reused += !rv;
  finish_open (d, rv ? XHTTP_FAILED : XHTTP_READY);
}

VLIB_NODE_FN (xh_owner_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  xh_worker_t *w = xh_worker ();
  int id = -1;
  u32 processed = 0;
  while (processed < XH_BATCH && (id = clib_interrupt_get_next_and_clear (w->commands, id)) != -1)
    {
      if (id >= XH_RETIRE_CMD)
	{
	  xh_parent_t *p = &w->parents[id - XH_RETIRE_CMD];
	  if (clib_atomic_load_acq_n (&p->state) == XH_RETIRING)
	    retire (p);
	}
      else if (id >= XH_OPEN_CMD)
	{
	  xh_dial_t *d = &xh_dials[vm->thread_index * XH_FLOWS + id - XH_OPEN_CMD];
	  if (clib_atomic_load_acq_n (&d->state) == XH_RESERVED)
	    open_reserved (d);
	}
      else
	{
	  xh_watch_t *watch = &w->watches[id];
	  u64 stamp = clib_atomic_load_acq_n (&watch->expired);
	  if (stamp && (stamp == clib_atomic_load_acq_n (&watch->activity) ||
			stamp == clib_atomic_load_acq_n (&watch->request)))
	    xh_release (&w->flows[id], XHTTP_TIMEOUT);
	}
      processed++;
    }
  if (processed == XH_BATCH)
    vlib_node_set_interrupt_pending (vm, node->node_index);
  return processed;
}

VLIB_REGISTER_NODE (xh_owner_node, static) = {
  .name = "mihomo-xhttp-owner",
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};

static int
xh_open (const mihomo_xhttp_endpoint_t *ep, u64 cookie, mihomo_xhttp_notify_t notify)
{
  if (!xh_workers || !ep || !notify || !ep->port || !ep->is_ip4 || !ep->ip.ip4.as_u32 ||
      ip4_address_is_multicast (&ep->ip.ip4) || ip4_address_is_global_broadcast (&ep->ip.ip4) ||
      !ep->hostname[0] || !memchr (ep->hostname, 0, sizeof (ep->hostname)) ||
      !memchr (ep->path, 0, sizeof (ep->path)) || strpbrk (ep->path, "# \r\n\t") ||
      strpbrk (ep->hostname, "/?# \r\n\t"))
    return SESSION_E_INVALID;
  xh_worker_t *w = xh_worker ();
  u32 base = vlib_get_thread_index () * XH_FLOWS;
  for (u32 i = base; i < base + XH_FLOWS; i++)
    if (!clib_atomic_load_acq_n (&xh_dials[i].state))
      {
	xh_dial_t *d = &xh_dials[i];
	d->request.endpoint = *ep;
	d->request.cookie = cookie;
	d->request.notify = notify;
	clib_atomic_store_rel_n (&d->state, XH_NEW);
	xh_signal_manager ();
	return 0;
      }
  w->stats.allocation_failures++;
  return SESSION_E_ALLOC;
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

/* A SYN can complete on any RX worker. Account for the CL half-opens,
 * the established TCP/TLS/HTTP chain, and the children of active parents. */
static int
reserve_pools (void)
{
  reserve_http = vlib_get_plugin_symbol ("http_plugin.so", "http_reserve_client_contexts");
  reserve_tls = vlib_get_plugin_symbol ("tlsopenssl_plugin.so", "openssl_reserve_client_contexts");
  if (!reserve_http || !reserve_tls)
    return SESSION_E_NOCRYPTOENG;
  u32 pending = XH_FLOWS;
  if (!transport_reserve_local_endpoints (pending + vlib_get_n_threads () * XH_PARENTS))
    return SESSION_E_ALLOC;
  for (u32 i = transport_cl_thread (); i < vlib_get_n_threads (); i++)
    {
      u32 chains = pending + XH_PARENTS;
      u32 connecting = i == transport_cl_thread () ? pending : 0;
      u32 streams = 2 * XH_FLOWS + XH_BATCH;
      if (!session_pool_reserve_aligned (session_main_get_worker (i)->sessions,
					 3 * (chains + connecting) + streams,
					 CLIB_CACHE_LINE_BYTES) ||
	  !session_pool_reserve_aligned (tcp_get_worker (i)->connections, chains + connecting,
					 CLIB_CACHE_LINE_BYTES) ||
	  !reserve_http (i, 4 * chains + connecting + streams) ||
	  !reserve_tls (i, chains + connecting))
	return SESSION_E_ALLOC;
    }
  return 0;
}

static int
attach (void)
{
  if (xh_workers)
    return 0;
  if (!session_main_is_enabled () || !vlib_thread_is_main_w_barrier ())
    return SESSION_E_INVALID;
  int rv = reserve_pools ();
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
  vec_validate (xh_dials, vlib_get_n_threads () * XH_FLOWS - 1);
  clib_interrupt_init (&dial_pending, vec_len (xh_dials));
  vec_validate_aligned (xh_workers, vlib_get_n_threads () - 1, CLIB_CACHE_LINE_BYTES);
  xh_worker_t *w;
  vec_foreach (w, xh_workers)
    {
      clib_interrupt_init (&w->commands, XH_RETIRE_CMD + XH_PARENTS);
      w->padding_seed = random_default_seed () ^ (w - xh_workers);
      w->stats.max_parents = XH_PARENTS;
      w->stats.max_streams = 2 * XH_FLOWS;
      for (u32 i = 0; i < XH_PARENTS; i++)
	w->parents[i].session = SESSION_INVALID_HANDLE;
      tw_timer_wheel_init_2t_1w_2048sl (&w->wheel, 0, .001, ~0);
    }
  return 0;
}

static void
xh_close (u64 handle)
{
  xh_flow_t *f = xh_lookup (handle);
  if (f)
    {
      f->cancelled = true;
      xh_arm (f, 1);
    }
}

static int
stats (u32 thread, mihomo_xhttp_stats_t *out)
{
  if (!xh_workers || thread >= vec_len (xh_workers) ||
      (thread != vlib_get_thread_index () && !vlib_thread_is_main_w_barrier ()))
    return -1;
  *out = xh_workers[thread].stats;
  return 0;
}

__clib_export const mihomo_xhttp_vft_t *
mihomo_xhttp_vft_get (void)
{
  static const mihomo_xhttp_vft_t vft = {
    .version = MIHOMO_XHTTP_ABI,
    .size = sizeof (vft),
    .attach = attach,
    .open = xh_open,
    .read = xh_read,
    .write = xh_write,
    .close = xh_close,
    .stats = stats,
  };
  return &vft;
}

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Mihomo XHTTP packet-up transport",
  .default_disabled = 1,
};
