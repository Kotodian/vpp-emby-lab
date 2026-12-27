/* SPDX-License-Identifier: Apache-2.0 */
#include <mihomo/mihomo.h>
#include <mihomo_vless/vless.h>
#include <http/http.h>
#include <vlib/api/api.h>
#include <vlib/unix/plugin.h>
#include <vlib/stats/stats.h>
#include <mihomo/mihomo_probe.api_types.h>
#include <mihomo/mihomo_probe.api_enum.h>

#define PROBE_LIMIT	   32
#define PROBE_HEADER_LIMIT 8192

enum
{
  PROBE_PENDING,
  PROBE_HTTP,
  PROBE_FAILED,
  PROBE_TIMEOUT,
  PROBE_CANCELLED,
};

/* Main assigns a generation-tagged slot. After dispatch only the Session
   callback owner touches the transport state. Main cancels under barrier. */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cache0);
  u64 id;
  u32 client, tag, outbound, state;
  f64 started, deadline;
  u32 delay_ms, dispatch;
  u16 status, port;
  bool proxy, consumed, dns_started;
  u32 closing;
  CLIB_CACHE_LINE_ALIGN_MARK (io);
  session_handle_t session, half_open;
  ip4_address_t address;
  u32 sent, received;
  char host[256], path[1024];
  u8 *authority, *request;
  vless_flow_t flow;
  mihomo_xhttp_endpoint_t endpoint;
  u8 response[PROBE_HEADER_LIMIT];
} probe_t;

STATIC_ASSERT_OFFSET_OF (probe_t, session, CLIB_CACHE_LINE_BYTES);
STATIC_ASSERT (sizeof (probe_t) % CLIB_CACHE_LINE_BYTES == 0, "probe slot alignment");
STATIC_ASSERT ((PROBE_LIMIT & (PROBE_LIMIT - 1)) == 0, "probe index mask");

static u16 probe_base;
#define REPLY_MSG_ID_BASE probe_base
#include <vlibapi/api_helper_macros.h>

static probe_t *jobs;
static u32 app_index = APP_INVALID_INDEX, generation, occupied, peak;
static u32 current_stat, peak_stat, full_stat, completed_stat[5];
static u64 full, completed[5];
static const vless_probe_vft_t *vless;
static typeof (mihomo_dns_resolve) *resolve;

static_always_inline probe_t *
by_tag (u32 tag)
{
  probe_t *p = &jobs[tag & (PROBE_LIMIT - 1)];
  return p->id && p->tag == tag ? p : 0;
}

static probe_t *
by_id (u32 client, u64 id)
{
  probe_t *p;
  vec_foreach (p, jobs)
    if (id && p->client == client && p->id == id && !p->consumed)
      return p;
  return 0;
}

static void
finish (probe_t *p, u32 state, u16 status)
{
  f64 now = vlib_time_now (vlib_get_main ());
  if (now >= p->deadline && state != PROBE_CANCELLED)
    state = PROBE_TIMEOUT;
  p->delay_ms = clib_max (1, (u32) ((clib_min (now, p->deadline) - p->started) * 1000 + 0.5));
  p->status = state == PROBE_HTTP ? status : 0;
  clib_atomic_store_rel_n (&p->state, state);
}

/* DIRECT connects via VPP HTTP in the default IPv4 table. */
static void
disconnect (session_t *s)
{
  s->opaque = ~0;
  vnet_disconnect_args_t args = { .app_index = app_index, .handle = s->handle };
  vnet_disconnect_session (&args);
}

static void
direct_done (probe_t *p, session_t *s, u16 status)
{
  p->session = SESSION_INVALID_HANDLE;
  disconnect (s);
  finish (p, status ? PROBE_HTTP : PROBE_FAILED, status);
}

/* VPP normalizes unregistered codes to their class in msg.code. Keep
   the exact status from the HTTP/1 control data for expected-status. */
static u16
status_line (const u8 *s)
{
  if ((memcmp (s, "HTTP/1.0 ", 9) && memcmp (s, "HTTP/1.1 ", 9)) || s[9] < '1' || s[9] > '5' ||
      s[10] < '0' || s[10] > '9' || s[11] < '0' || s[11] > '9' || (s[12] != ' ' && s[12] != '\r'))
    return 0;
  return (s[9] - '0') * 100 + (s[10] - '0') * 10 + s[11] - '0';
}

static int
direct_rx (session_t *s)
{
  probe_t *p = by_tag (s->opaque);
  if (!p || p->state || p->session != s->handle)
    return 0;
  http_msg_t msg;
  if (svm_fifo_max_dequeue_cons (s->rx_fifo) < sizeof (msg))
    return 0;
  int n = svm_fifo_dequeue (s->rx_fifo, sizeof (msg), (u8 *) &msg);
  u8 line[13];
  u16 status = 0;
  if (n == sizeof (msg) && msg.type == HTTP_MSG_REPLY && msg.data.len >= sizeof (line) &&
      svm_fifo_dequeue (s->rx_fifo, sizeof (line), line) == sizeof (line))
    status = status_line (line);
  direct_done (p, s, status);
  return 0;
}

static void
direct_closed (session_t *s)
{
  probe_t *p = by_tag (s->opaque);
  if (p && !p->state && p->session == s->handle)
    direct_done (p, s, 0);
}

static void
direct_cleanup (session_t *s, session_cleanup_ntf_t ntf)
{
  probe_t *p = by_tag (s->opaque);
  if (p && !p->state && p->session == s->handle)
    {
      p->session = SESSION_INVALID_HANDLE;
      finish (p, PROBE_FAILED, 0);
    }
}

static int
connected (u32 app, u32 tag, session_t *s, session_error_t error)
{
  probe_t *p = by_tag (tag);
  if (!p || p->state)
    return -1;
  if (error || !s)
    {
      finish (p, error == SESSION_E_TIMEDOUT ? PROBE_TIMEOUT : PROBE_FAILED, 0);
      return 0;
    }
  s->opaque = tag;
  p->session = s->handle;
  http_msg_t msg = { .type = HTTP_MSG_REQUEST, .method_type = HTTP_REQ_HEAD };
  msg.data.type = HTTP_MSG_DATA_INLINE;
  msg.data.scheme = HTTP_URL_SCHEME_HTTP;
  msg.data.target_path_len = strlen (p->path);
  msg.data.target_authority_offset = msg.data.target_path_len;
  msg.data.target_authority_len = vec_len (p->authority);
  msg.data.len = msg.data.target_path_len + msg.data.target_authority_len;
  msg.data.body_offset = msg.data.headers_offset = msg.data.len;
  svm_fifo_seg_t segs[] = {
    { (u8 *) &msg, sizeof (msg) },
    { (u8 *) p->path, msg.data.target_path_len },
    { p->authority, vec_len (p->authority) },
  };
  int n = svm_fifo_enqueue_segments (s->tx_fifo, segs, ARRAY_LEN (segs), 0);
  if (n != sizeof (msg) + msg.data.len ||
      (svm_fifo_set_event (s->tx_fifo) && session_program_tx_io_evt (s->handle, SESSION_IO_EVT_TX)))
    direct_done (p, s, 0);
  return 0;
}

static int
segment (u32 worker, u64 handle)
{
  return 0;
}

static int
reject_accept (session_t *s)
{
  return -1;
}

static int
attach_direct (void)
{
  if (app_index != APP_INVALID_INDEX)
    return 0;
  session_cb_vft_t cb = {
    .session_accept_callback = reject_accept,
    .add_segment_callback = segment,
    .del_segment_callback = segment,
    .session_connected_callback = connected,
    .session_disconnect_callback = direct_closed,
    .session_reset_callback = direct_closed,
    .session_cleanup_callback = direct_cleanup,
    .builtin_app_rx_callback = direct_rx,
  };
  transport_client_capacity_t capacity = {
    .connections = PROBE_LIMIT,
    .half_opens = PROBE_LIMIT,
    .streams = PROBE_LIMIT,
    .crypto_engine = CRYPTO_ENGINE_OPENSSL,
  };
  if (transport_reserve_client (TRANSPORT_PROTO_HTTP, &capacity))
    return VNET_API_ERROR_UNSUPPORTED;
  u64 options[APP_OPTIONS_N_OPTIONS] = {
    [APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN | APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE,
    [APP_OPTIONS_SEGMENT_SIZE] = 4 << 20,
    [APP_OPTIONS_RX_FIFO_SIZE] = 32 << 10,
    [APP_OPTIONS_TX_FIFO_SIZE] = 16 << 10,
  };
  vnet_app_attach_args_t a = { .api_client_index = ~0,
			       .name = format (0, "mihomo-probe"),
			       .session_cb_vft = &cb,
			       .options = options };
  int rv = vnet_application_attach (&a);
  vec_free (a.name);
  if (rv)
    return VNET_API_ERROR_INIT_FAILED;
  app_index = a.app_index;
  return 0;
}

/* The tunneled byte stream contains an HTTP/1 response after the
   VLESS response and optional addons. Require a complete header block. */
static int
response_status (probe_t *p)
{
  u8 *s = p->response;
  u8 *end = s + p->received;
  while (end - s >= 13)
    {
      u16 status = status_line (s);
      if (!status)
	return -1;
      u8 *boundary = memmem (s, end - s, "\r\n\r\n", 4);
      if (!boundary)
	break;
      if (status >= 200 || status == 101)
	return status;
      s = boundary + 4;
    }
  return 0;
}

static void
proxy_io (u64 cookie, u64 handle, mihomo_xhttp_event_t event)
{
  probe_t *p = by_tag (cookie);
  if (!p || p->state)
    {
      if (event == XHTTP_READY)
	vless->close (handle);
      /* A terminal event can beat the queued owner close. Do not close
	 a new stream that subsequently reuses the same Session handle. */
      else if (p && p->closing &&
	       (event == XHTTP_TIMEOUT || event == XHTTP_FAILED || event == XHTTP_EOF))
	p->session = SESSION_INVALID_HANDLE;
      return;
    }
  if (event == XHTTP_TIMEOUT || event == XHTTP_FAILED || event == XHTTP_EOF)
    {
      p->session = SESSION_INVALID_HANDLE;
      finish (p, event == XHTTP_TIMEOUT ? PROBE_TIMEOUT : PROBE_FAILED, 0);
      return;
    }
  if (event == XHTTP_READY)
    p->session = p->flow.handle = handle;
  if (p->session != handle)
    return;
  int status = 0;
  if (p->flow.request_sent < p->flow.request_size)
    {
      int rv = vless->request (&p->flow, p->host);
      if (rv < 0)
	goto done;
      if (!rv)
	return;
    }
  if (p->sent < vec_len (p->request))
    {
      int n = vless->write (handle, p->request + p->sent, vec_len (p->request) - p->sent);
      if (n < 0)
	goto done;
      p->sent += n;
      if (p->sent < vec_len (p->request))
	return;
    }
  while (p->received < sizeof (p->response))
    {
      int n = vless->read (&p->flow, p->response + p->received, sizeof (p->response) - p->received);
      if (n < 0)
	break;
      if (!n)
	return;
      p->received += n;
      status = response_status (p);
      if (status)
	break;
    }
done:
  vless->close (handle);
  p->session = SESSION_INVALID_HANDLE;
  finish (p, status > 0 ? PROBE_HTTP : PROBE_FAILED, status);
}

static void
dispatch (probe_t *p)
{
  if (p->proxy)
    {
      if (vless->open (&p->endpoint, p->tag, proxy_io))
	finish (p, PROBE_FAILED, 0);
      return;
    }
  if (!p->address.as_u32)
    {
      mihomo_dns_result_t result;
      if (!resolve || resolve (vlib_get_main (), p->host, p->dns_started, &result) ||
	  result.state == MIHOMO_DNS_STATE_MISSING)
	{
	  finish (p, PROBE_FAILED, 0);
	  return;
	}
      if (result.state == MIHOMO_DNS_STATE_PENDING)
	{
	  p->dns_started = true;
	  clib_atomic_store_rel_n (&p->dispatch, 1);
	  return;
	}
      p->address = result.address;
    }
  vnet_connect_args_t a = { .app_index = app_index,
			    .api_context = p->tag,
			    .sep_ext = SESSION_ENDPOINT_CFG_NULL };
  a.sep.is_ip4 = 1;
  a.sep.ip.ip4 = p->address;
  a.sep.port = clib_host_to_net_u16 (p->port);
  a.sep.transport_proto = TRANSPORT_PROTO_HTTP;
  transport_endpt_ext_cfg_t *ext = session_endpoint_add_ext_cfg (
    &a.sep_ext, TRANSPORT_ENDPT_EXT_CFG_CONNECT_DEADLINE, sizeof (u32));
  ext->opaque = (u32) (u64) (p->deadline * 1000);
  int rv = vnet_connect (&a);
  session_endpoint_free_ext_cfgs (&a.sep_ext);
  if (rv)
    finish (p, PROBE_FAILED, 0);
  else
    p->half_open = a.sh;
}

static void
close_owner (probe_t *p)
{
  if (p->proxy)
    {
      if (p->session != SESSION_INVALID_HANDLE)
	vless->close (p->session);
    }
  else
    {
      session_t *s = session_get_from_handle_if_valid (p->session);
      if (s && s->opaque == p->tag)
	disconnect (s);
    }
  clib_atomic_store_rel_n (&p->closing, 0);
}

/* One pending bit per slot and command. Dispatch is withdrawn under the
   barrier before slot reuse. Close pins the slot until the owner acks it. */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cache0);
  u32 start, close;
} probe_commands_t;

STATIC_ASSERT (PROBE_LIMIT <= 32, "probe command bitmap");
static probe_commands_t *commands;
static vlib_node_registration_t probe_owner_node;

VLIB_NODE_FN (probe_owner_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  probe_commands_t *cmd = &commands[vm->thread_index];
  u32 close = clib_atomic_swap_acq_n (&cmd->close, 0);
  u32 start = clib_atomic_swap_acq_n (&cmd->start, 0);
  uword slot;
  foreach_set_bit_index (slot, close)
    close_owner (&jobs[slot]);
  foreach_set_bit_index (slot, start)
    dispatch (&jobs[slot]);
  return 0;
}

VLIB_REGISTER_NODE (probe_owner_node, static) = {
  .name = "mihomo-probe-owner",
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};

static void
schedule_owner (probe_t *p, u32 owner, bool close)
{
  probe_commands_t *cmd = &commands[owner];
  u32 *pending = close ? &cmd->close : &cmd->start;
  clib_atomic_fetch_or (pending, 1u << (p - jobs));
  vlib_node_set_interrupt_pending (vlib_get_main_by_index (owner), probe_owner_node.index);
}

/* Called under the barrier. Pending dials may still deliver a tagged
   callback after cancellation. A stale READY releases its own stream. */
static void
stop_probe (probe_t *p, u32 state)
{
  if (p->state)
    return;
  commands[transport_cl_thread ()].start &= ~(1u << (p - jobs));
  finish (p, state, 0);
  if (p->session != SESSION_INVALID_HANDLE)
    {
      p->closing = 1;
      schedule_owner (p, session_thread_from_handle (p->session), true);
    }
  else if (p->half_open != SESSION_INVALID_HANDLE)
    {
      session_t *ho = session_get_from_handle_if_valid (p->half_open);
      if (ho && (ho->flags & SESSION_F_HALF_OPEN) && ho->opaque == p->tag &&
	  ho->session_state == SESSION_STATE_CONNECTING)
	session_cleanup_half_open (p->half_open);
    }
}

static void
retire (probe_t *p)
{
  if (p->outbound != INDEX_INVALID)
    {
      mihomo_outbound_get (p->outbound)->memberships--;
      p->outbound = INDEX_INVALID;
      vlib_stats_set_gauge (completed_stat[p->state], ++completed[p->state]);
      vec_free (p->authority);
      vec_free (p->request);
      clib_memset (&p->flow, 0, sizeof (p->flow));
    }
  if (p->consumed && !clib_atomic_load_acq_n (&p->closing))
    {
      p->id = 0;
      vlib_stats_set_gauge (current_stat, --occupied);
    }
}

static clib_error_t *
probe_reap (u32 client)
{
  probe_t *p;
  vec_foreach (p, jobs)
    if (p->id && p->client == client)
      p->consumed = true;
  return 0;
}

VL_MSG_API_REAPER_FUNCTION (probe_reap);

static uword
probe_process (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *frame)
{
  while (1)
    {
      if (occupied)
	vlib_process_wait_for_event_or_clock (vm, 0.01);
      else
	vlib_process_wait_for_event (vm);
      vlib_process_get_events (vm, 0);
      probe_t *p;
      f64 now = vlib_time_now (vm);
      bool barrier = false;
      vec_foreach (p, jobs)
	{
	  if (!p->id)
	    continue;
	  u32 state = clib_atomic_load_acq_n (&p->state);
	  if (!state && !p->consumed && now < p->deadline)
	    {
	      if (clib_atomic_swap_acq_n (&p->dispatch, 0))
		schedule_owner (p, transport_cl_thread (), false);
	      continue;
	    }
	  if (state && p->outbound == INDEX_INVALID && !p->consumed &&
	      now < p->started + p->delay_ms * 0.001 + 60)
	    continue;
	  if (!barrier)
	    {
	      vlib_worker_thread_barrier_sync (vm);
	      barrier = true;
	    }
	  stop_probe (p, p->consumed ? PROBE_CANCELLED : PROBE_TIMEOUT);
	  if (now >= p->started + p->delay_ms * 0.001 + 60)
	    p->consumed = true;
	  retire (p);
	}
      if (barrier)
	vlib_worker_thread_barrier_release (vm);
    }
  return 0;
}

VLIB_REGISTER_NODE (probe_process_node) = {
  .function = probe_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "mihomo-probe",
};

static bool
valid_text (const u8 *s, u32 size, bool host)
{
  if (!s[0] || !memchr (s, 0, size))
    return false;
  for (; *s; s++)
    if (*s <= ' ' || *s >= 127 || *s == '#' || (host && strchr ("/?:@\\", *s)))
      return false;
  return true;
}

static int
start_probe (vl_api_mihomo_probe_start_t *mp)
{
  if (!mp->id || !mp->port || !mp->timeout_ms || mp->timeout_ms > 60000 || !mp->outbound[0] ||
      !memchr (mp->outbound, 0, sizeof (mp->outbound)) ||
      !valid_text (mp->host, sizeof (mp->host), true) || mp->path[0] != '/' ||
      !valid_text (mp->path, sizeof (mp->path), false) || mp->address[0] >= 224)
    return VNET_API_ERROR_INVALID_VALUE;
  if (by_id (mp->client_index, mp->id))
    return VNET_API_ERROR_ENTRY_ALREADY_EXISTS;
  uword *index = hash_get_mem (mihomo_main.outbound_by_name, mp->outbound);
  if (!index)
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  if (!session_main_is_enabled ())
    return VNET_API_ERROR_UNSUPPORTED;
  mihomo_outbound_t *ob = mihomo_outbound_get (*index);
  if (ob->action != MIHOMO_ACTION_DIRECT && (ob->action != MIHOMO_ACTION_SESSION || !vless))
    return VNET_API_ERROR_UNSUPPORTED;
  if (occupied == PROBE_LIMIT)
    {
      vlib_stats_set_gauge (full_stat, ++full);
      return VNET_API_ERROR_LIMIT_EXCEEDED;
    }
  if (!jobs)
    {
      vec_validate_aligned (jobs, PROBE_LIMIT - 1, CLIB_CACHE_LINE_BYTES);
      vec_validate_aligned (commands, vlib_get_n_threads () - 1, CLIB_CACHE_LINE_BYTES);
    }
  probe_t *p = jobs;
  while (p->id)
    p++;
  clib_memset (p, 0, sizeof (*p));
  p->session = p->half_open = SESSION_INVALID_HANDLE;
  p->proxy = ob->action == MIHOMO_ACTION_SESSION;
  p->port = mp->port;
  clib_memcpy_fast (&p->address, mp->address, sizeof (p->address));
  clib_memcpy_fast (p->host, mp->host, sizeof (p->host));
  clib_memcpy_fast (p->path, mp->path, sizeof (p->path));
  int rv = p->proxy ?
	     vless->prepare (mp->outbound, &p->flow, &p->endpoint, &p->address,
			     clib_host_to_net_u16 (p->port), p->address.as_u32 ? 0 : p->host) :
	     attach_direct ();
  if (rv)
    return rv;
  p->authority = format (0, "%s", p->host);
  if (p->port != 80)
    p->authority = format (p->authority, ":%u", p->port);
  if (p->proxy)
    p->request = format (0, "HEAD %s HTTP/1.1\r\nHost: %v\r\nConnection: close\r\n\r\n", p->path,
			 p->authority);
  p->id = mp->id;
  p->client = mp->client_index;
  p->tag = ++generation * PROBE_LIMIT + (p - jobs);
  if (p->tag == ~0u)
    p->tag = ++generation * PROBE_LIMIT + (p - jobs);
  p->outbound = *index;
  ob->memberships++;
  p->started = vlib_time_now (vlib_get_main ());
  p->deadline = p->started + mp->timeout_ms * 0.001;
  p->dispatch = 1;
  peak = clib_max (peak, occupied + 1);
  vlib_stats_set_gauge (current_stat, ++occupied);
  vlib_stats_set_gauge (peak_stat, peak);
  vlib_process_signal_event (vlib_get_main (), probe_process_node.index, 1, 0);
  return 0;
}

static void
vl_api_mihomo_probe_start_t_handler (vl_api_mihomo_probe_start_t *mp)
{
  vl_api_mihomo_probe_start_reply_t *rmp;
  int rv = start_probe (mp);
  REPLY_MACRO_END (VL_API_MIHOMO_PROBE_START_REPLY);
}

static void
vl_api_mihomo_probe_cancel_t_handler (vl_api_mihomo_probe_cancel_t *mp)
{
  vl_api_mihomo_probe_cancel_reply_t *rmp;
  probe_t *p = by_id (mp->client_index, mp->id);
  int rv = p ? 0 : VNET_API_ERROR_NO_SUCH_ENTRY;
  if (p)
    {
      stop_probe (p, PROBE_CANCELLED);
      retire (p);
    }
  REPLY_MACRO_END (VL_API_MIHOMO_PROBE_CANCEL_REPLY);
}

static void
vl_api_mihomo_probe_get_t_handler (vl_api_mihomo_probe_get_t *mp)
{
  vl_api_mihomo_probe_get_reply_t *rmp;
  probe_t *p = by_id (mp->client_index, mp->id);
  int rv = p ? 0 : VNET_API_ERROR_NO_SUCH_ENTRY;
  REPLY_MACRO2_END (VL_API_MIHOMO_PROBE_GET_REPLY, ({
		      rmp->state = p ? p->state : 0;
		      rmp->status = p ? p->status : 0;
		      rmp->delay_ms = p ? p->delay_ms : 0;
		      if (p && p->state)
			{
			  p->consumed = true;
			  retire (p);
			}
		    }));
}

#include <mihomo/mihomo_probe.api.c>

static clib_error_t *
probe_init (vlib_main_t *vm)
{
  vless = vlib_get_plugin_symbol ("mihomo_vless_plugin.so", "mihomo_vless_probe");
  resolve = vlib_get_plugin_symbol ("mihomo_dns_plugin.so", "mihomo_dns_resolve");
  current_stat = vlib_stats_add_gauge ("/mihomo/probe/current");
  peak_stat = vlib_stats_add_gauge ("/mihomo/probe/peak");
  full_stat = vlib_stats_add_gauge ("/mihomo/probe/allocation-failures");
  const char *names[] = { "", "http", "failed", "timeout", "cancelled" };
  for (u32 i = 1; i < ARRAY_LEN (names); i++)
    completed_stat[i] = vlib_stats_add_gauge ("/mihomo/probe/%s", names[i]);
  return 0;
}

VLIB_INIT_FUNCTION (probe_init);

static clib_error_t *
probe_api_init (vlib_main_t *vm)
{
  probe_base = setup_message_id_table ();
  return 0;
}

VLIB_API_INIT_FUNCTION (probe_api_init);
