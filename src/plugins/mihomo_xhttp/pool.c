/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_xhttp/internal.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <openssl/rand.h>
#include <vppinfra/interrupt.h>
#include <vppinfra/random.h>

xh_worker_t *xh_workers;
static u32 app_index;

/* TCP completion may migrate from transport_cl_thread to any RX worker.
 * Only the immutable dial request crosses that boundary. A generation
 * distinguishes late completions from a reallocated slot after timeout. */
typedef struct
{
  xh_open_t request;
  u32 token;
  u64 command;
  f64 deadline;
  /* Written and consumed exclusively by transport_cl_thread. */
  session_handle_t half_open;
} xh_dial_t;

static xh_dial_t *dials;
static void *dial_pending;
static vlib_node_registration_t xh_connect_node;

/* Each worker publishes only its own slots. The connect node and the
 * completion worker claim one by token. Zero is free, ~0 is claimed. */
static xh_dial_t *
claim (u32 token)
{
  xh_dial_t *d = &dials[token % vec_len (dials)];
  return clib_atomic_cmp_and_swap (&d->token, token, ~0U) == token ? d : 0;
}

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
  f->notify = 0;
  if (event != XHTTP_EOF && f->parent->count == 1)
    f->parent->closing = true;
  xh_drop (f->post.session);
  xh_drop (f->get.session);
  vec_free (f->target);
  vec_free (f->query);
  vec_free (f->pending);
  w->stats.streams -= 2;
  if (!--f->parent->count)
    f->parent->idle_since = xh_now ();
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
  f->handle =
    ((u64) vlib_get_thread_index () << 32) | (u32) (++w->generation * XH_FLOWS + (f - w->flows));
  u8 id[16];
  int rv = SESSION_E_INVALID;
  if (RAND_bytes (id, sizeof (id)) != 1)
    goto fail;
  id[6] = (id[6] & 15) | 0x40;
  id[8] = (id[8] & 63) | 0x80;
  const char *path = r->endpoint.path;
  const char *query = strchr (path, '?');
  u32 len = query ? query - path : strlen (path);
  if (*path != '/')
    vec_add1 (f->target, '/');
  if (len)
    vec_add (f->target, (u8 *) path, len);
  if (query && query[1])
    f->query = format (0, "%s", query);
  if (f->target[vec_len (f->target) - 1] != '/')
    vec_add1 (f->target, '/');
  f->base_len = vec_len (f->target);
  for (u32 i = 0; i < sizeof (id); i++)
    {
      if (i == 4 || i == 6 || i == 8 || i == 10)
	vec_add1 (f->target, '-');
      f->target = format (f->target, "%02x", id[i]);
    }

  /* Reserve both slots before emitting GET. Otherwise long downloads
   * could occupy every peer slot and permanently starve uploads. */
  if ((rv = xh_child (f, &f->get)) || (rv = xh_child (f, &f->post)) || (rv = xh_request (f, false)))
    goto fail;
  p->count++;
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

static void
retire (xh_parent_t *p)
{
  ASSERT (!p->count);
  xh_drop (p->session);
  p->session = SESSION_INVALID_HANDLE;
  p->closing = false;
  xh_worker ()->stats.parents--;
}

static int
connected (u32 app, u32 token, session_t *s, session_error_t error)
{
  xh_worker_t *w = xh_worker ();
  xh_dial_t *d = claim (token);
  xh_open_t r = {};
  if (d)
    {
      r = d->request;
      clib_atomic_store_rel_n (&d->token, 0);
    }
  if (!r.notify || error || !s || http_session_get_version (s) != HTTP_VERSION_2)
    {
      if (!error && s)
	xh_drop (session_handle (s));
      goto fail;
    }

  xh_parent_t *p;
  for (p = w->parents; p < w->parents + XH_PARENTS; p++)
    if (p->session == SESSION_INVALID_HANDLE && !p->closing)
      break;
  if (p == w->parents + XH_PARENTS)
    {
      w->stats.allocation_failures++;
      xh_drop (session_handle (s));
      goto fail;
    }
  *p = (xh_parent_t){ .session = session_handle (s), .endpoint = r.endpoint };
  s->opaque = XH_PARENT_BIT | (p - w->parents);
  w->stats.parents++;
  w->stats.peak_parents = clib_max (w->stats.parents, w->stats.peak_parents);
  if (!start_flow (p, &r))
    return 0;
  retire (p);
fail:
  if (r.notify)
    {
      w->stats.failed++;
      r.notify (r.cookie, ~0ULL, XHTTP_FAILED);
    }
  return 0;
}

static void
dial (u32 token)
{
  xh_dial_t *d = claim (token);
  if (!d)
    return;
  mihomo_xhttp_endpoint_t ep = d->request.endpoint;
  clib_atomic_store_rel_n (&d->token, token);
  vnet_connect_args_t a = { .app_index = app_index,
			    .api_context = token,
			    .sep_ext = SESSION_ENDPOINT_CFG_NULL };
  a.sep.ip = ep.ip;
  a.sep.is_ip4 = ep.is_ip4;
  a.sep.port = ep.port;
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
  clib_memcpy_fast (c->hostname, ep.hostname, strlen (ep.hostname) + 1);
  int rv = vnet_connect (&a);
  d->half_open = rv ? SESSION_INVALID_HANDLE : a.sh;
  session_endpoint_free_ext_cfgs (&a.sep_ext);
  if (rv)
    connected (app_index, token, 0, rv);
}

static void
cancel_dial (u32 token)
{
  xh_dial_t *d = &dials[token % vec_len (dials)];
  /* Completion may already have retired the HTTP half-open. The handle
   * alone cannot distinguish a new user of the same Session pool slot. */
  if (d->half_open != SESSION_INVALID_HANDLE)
    {
      session_t *s = session_get_from_handle_if_valid (d->half_open);
      if (s && (s->flags & SESSION_F_HALF_OPEN) && s->opaque == token &&
	  session_get_transport_proto (s) == TRANSPORT_PROTO_HTTP)
	session_cleanup_half_open (d->half_open);
    }
  clib_atomic_store_rel_n (&d->token, 0);
}

/* A timeout can supersede an unprocessed connect. Publish both the
 * generation and operation together, then wake the sole consumer. */
static void
schedule_dial (u32 token, bool cancel)
{
  u32 id = token % vec_len (dials);
  clib_atomic_store_rel_n (&dials[id].command, ((u64) token << 1) | cancel);
  clib_interrupt_set_atomic (dial_pending, id);
  vlib_node_set_interrupt_pending (vlib_get_main_by_index (transport_cl_thread ()),
				   xh_connect_node.index);
}

VLIB_NODE_FN (xh_connect_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  int id = -1;
  u32 processed = 0;
  while (processed < 16 && (id = clib_interrupt_get_next_and_clear (dial_pending, id)) != -1)
    {
      u64 command = clib_atomic_swap_acq_n (&dials[id].command, 0);
      if (command & 1)
	cancel_dial (command >> 1);
      else if (command)
	dial (command >> 1);
      processed++;
    }
  if (processed == 16)
    vlib_node_set_interrupt_pending (vm, node->node_index);
  return processed;
}

VLIB_REGISTER_NODE (xh_connect_node, static) = {
  .name = "mihomo-xhttp-connect",
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};

bool
xh_scan (f64 now)
{
  xh_worker_t *w = xh_worker ();
  for (xh_parent_t *p = w->parents; p < w->parents + XH_PARENTS; p++)
    if ((p->closing || p->session != SESSION_INVALID_HANDLE) && !p->count &&
	(p->closing || now - p->idle_since >= XH_TIMEOUT))
      retire (p);

  bool pending = false;
  xh_dial_t *base = dials + vlib_get_thread_index () * XH_FLOWS;
  for (xh_dial_t *d = base; d < base + XH_FLOWS; d++)
    {
      u32 token = clib_atomic_load_acq_n (&d->token);
      if (!token)
	continue;
      if (token == ~0U || now < d->deadline || !claim (token))
	{
	  pending = true;
	  continue;
	}
      xh_open_t r = d->request;
      schedule_dial (token, true);
      w->stats.timed_out++;
      r.notify (r.cookie, ~0ULL, XHTTP_TIMEOUT);
      pending = true;
    }
  return pending || w->stats.parents;
}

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
  xh_open_t r = { .endpoint = *ep, .cookie = cookie, .notify = notify };
  for (xh_parent_t *p = w->parents; p < w->parents + XH_PARENTS; p++)
    {
      if (p->session == SESSION_INVALID_HANDLE || p->closing || p->count >= XH_PER_PARENT ||
	  p->endpoint.port != ep->port || p->endpoint.is_ip4 != ep->is_ip4 ||
	  p->endpoint.ip.ip4.as_u32 != ep->ip.ip4.as_u32 ||
	  strcmp (p->endpoint.hostname, ep->hostname))
	continue;
      int rv = start_flow (p, &r);
      if (!rv)
	{
	  w->stats.reused++;
	  return 0;
	}
      if (rv != SESSION_E_MAX_STREAMS_HIT)
	return rv;
    }

  if (w->stats.parents == XH_PARENTS)
    {
      w->stats.allocation_failures++;
      return SESSION_E_ALLOC;
    }
  u32 base = vlib_get_thread_index () * XH_FLOWS;
  for (u32 i = base; i < base + XH_FLOWS; i++)
    if (!clib_atomic_load_acq_n (&dials[i].token))
      {
	xh_dial_t *d = &dials[i];
	d->request = r;
	d->deadline = xh_now () + XH_TIMEOUT;
	if (++w->dial_generation >= (~0U / vec_len (dials)))
	  w->dial_generation = 1;
	u32 token = w->dial_generation * vec_len (dials) + i;
	clib_atomic_store_rel_n (&d->token, token);
	xh_wake ();
	schedule_dial (token, false);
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

static int
attach (void)
{
  if (xh_workers)
    return 0;
  if (!session_main_is_enabled () || !vlib_thread_is_main_w_barrier ())
    return SESSION_E_INVALID;
  if (!vlib_get_plugin_symbol ("http_plugin.so", "vlib_plugin_registration") ||
      !vlib_get_plugin_symbol ("tlsopenssl_plugin.so", "vlib_plugin_registration"))
    return SESSION_E_NOCRYPTOENG;
  u64 options[APP_OPTIONS_N_OPTIONS] = {
    [APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN,
    [APP_OPTIONS_SEGMENT_SIZE] = 16 << 20,
    [APP_OPTIONS_ADD_SEGMENT_SIZE] = 16 << 20,
    [APP_OPTIONS_RX_FIFO_SIZE] = XH_FIFO,
    [APP_OPTIONS_TX_FIFO_SIZE] = XH_FIFO,
    [APP_OPTIONS_TLS_ENGINE] = CRYPTO_ENGINE_OPENSSL,
  };
  vnet_app_attach_args_t a = { .api_client_index = ~0,
			       .name = format (0, "mihomo-xhttp"),
			       .session_cb_vft = &callbacks,
			       .options = options };
  int rv = vnet_application_attach (&a);
  vec_free (a.name);
  if (rv)
    return rv;
  app_index = a.app_index;
  vec_validate (dials, vlib_get_n_threads () * XH_FLOWS - 1);
  clib_interrupt_init (&dial_pending, vec_len (dials));
  xh_dial_t *d;
  vec_foreach (d, dials)
    d->half_open = SESSION_INVALID_HANDLE;
  vec_validate_aligned (xh_workers, vlib_get_n_threads () - 1, CLIB_CACHE_LINE_BYTES);
  xh_worker_t *w;
  vec_foreach (w, xh_workers)
    {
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
