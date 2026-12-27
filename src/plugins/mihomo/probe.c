/* SPDX-License-Identifier: Apache-2.0 */
#include <mihomo/mihomo.h>
#include <arpa/inet.h>
#include <mihomo_vless/vless.h>
#include <mihomo_vless/xhttp/cancel.h>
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
  PROBE_LOCAL_ERROR,
  PROBE_N_STATES,
};

/* Main publishes a start to CL. A fast RX owner can finish the request
   before CL records the half-open returned by vnet_connect. */
enum
{
  DISPATCH_DNS,
  DISPATCH_QUEUED,
  DISPATCH_DONE,
};

/* Main pins the slot until CL and all Session owners have detached. */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cache0);
  u64 id;
  u32 client, outbound, state;
  f64 started, deadline;
  u32 delay_ms, dispatch;
  u16 status, port;
  bool proxy, consumed, tls;
  u32 closing, dial;
  CLIB_CACHE_LINE_ALIGN_MARK (io);
  session_handle_t session, half_open;
  ip4_address_t address;
  u32 sent, received, stream_outbound;
  char host[256], path[1024];
  u8 *authority, *request;
  vless_flow_t flow;
  mihomo_xhttp_endpoint_t endpoint;
  u8 response[PROBE_HEADER_LIMIT];
} probe_t;

STATIC_ASSERT_OFFSET_OF (probe_t, session, CLIB_CACHE_LINE_BYTES);
STATIC_ASSERT (sizeof (probe_t) % CLIB_CACHE_LINE_BYTES == 0, "probe slot alignment");

static u16 probe_base;
#define REPLY_MSG_ID_BASE probe_base
#include <vlibapi/api_helper_macros.h>

static probe_t *jobs;
static u32 app_index = APP_INVALID_INDEX, occupied, peak;
static u32 current_stat, peak_stat, full_stat, completed_stat[PROBE_N_STATES];
static u64 full, completed[PROBE_N_STATES];
static const vless_probe_vft_t *vless;
static vlib_node_registration_t probe_owner_node, probe_process_node;
/* CL owns the slot numbers independently of reusable job storage. Main
   can claim a waiter's bit on cancellation without stopping workers. */
static u32 dns_slots[PROBE_LIMIT], dns_waiters;
static u32 (*stream_proto) (void);

static_always_inline probe_t *
by_index (u64 index)
{
  return index < vec_len (jobs) && jobs[index].id ? jobs + index : 0;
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

/* Coalesce completions on main without RPCs or periodic scans. */
static void
notify_main (void)
{
  vlib_node_set_interrupt_pending (vlib_get_main_by_index (0), probe_owner_node.index);
}

static void
ack_close (probe_t *p)
{
  if (clib_atomic_fetch_sub_rel (&p->closing, 1) == 1)
    notify_main ();
}

static void
finish (probe_t *p, u32 state, u16 status)
{
  f64 now = vlib_time_now (vlib_get_main ());
  if (now >= p->deadline && state != PROBE_CANCELLED && state != PROBE_LOCAL_ERROR)
    state = PROBE_TIMEOUT;
  p->delay_ms = clib_max (1, (u32) ((clib_min (now, p->deadline) - p->started) * 1000 + 0.5));
  p->status = state == PROBE_HTTP ? status : 0;
  clib_atomic_store_rel_n (&p->state, state);
  notify_main ();
}

/* DIRECT and HTTPS share the VPP HTTP client. */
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
  probe_t *p = by_index (s->opaque);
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
  probe_t *p = by_index (s->opaque);
  if (p && !p->state && p->session == s->handle)
    direct_done (p, s, 0);
}

static void
direct_cleanup (session_t *s, session_cleanup_ntf_t ntf)
{
  probe_t *p = by_index (s->opaque);
  if (p && p->session == s->handle)
    {
      s->opaque = ~0;
      p->session = SESSION_INVALID_HANDLE;
      if (!p->state)
	finish (p, PROBE_FAILED, 0);
    }
}

static int
connected (u32 app, u32 index, session_t *s, session_error_t error)
{
  probe_t *p = by_index (index);
  if (!p || p->state)
    {
      if (s)
	s->opaque = ~0;
      return -1;
    }
  if (error || !s)
    {
      finish (p,
	      error == SESSION_E_TIMEDOUT	    ? PROBE_TIMEOUT :
	      mihomo_session_resource_error (error) ? PROBE_LOCAL_ERROR :
						      PROBE_FAILED,
	      0);
      return 0;
    }
  s->opaque = index;
  p->session = s->handle;
  http_msg_t msg = { .type = HTTP_MSG_REQUEST, .method_type = HTTP_REQ_HEAD };
  msg.data.type = HTTP_MSG_DATA_INLINE;
  msg.data.scheme = p->tls ? HTTP_URL_SCHEME_HTTPS : HTTP_URL_SCHEME_HTTP;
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
    {
      disconnect (s);
      finish (p, PROBE_LOCAL_ERROR, 0);
    }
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
  probe_t *p = by_index (cookie);
  bool terminal = event == XHTTP_TIMEOUT || event == XHTTP_FAILED || event == XHTTP_EOF ||
		  event == XHTTP_LOCAL_ERROR;
  if (!p)
    return;
  if (terminal)
    vless->cleanup (&p->flow);
  if (p->state)
    {
      /* A terminal notification may precede the queued close command.
	 Both owners must release their references before slot reuse. */
      if (terminal)
	{
	  p->session = SESSION_INVALID_HANDLE;
	  ack_close (p);
	}
      return;
    }
  if (terminal)
    {
      p->session = SESSION_INVALID_HANDLE;
      finish (p,
	      event == XHTTP_TIMEOUT	 ? PROBE_TIMEOUT :
	      event == XHTTP_LOCAL_ERROR ? PROBE_LOCAL_ERROR :
					   PROBE_FAILED,
	      0);
      return;
    }
  if (event == XHTTP_BOUND)
    {
      p->session = p->flow.handle = handle;
      return;
    }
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
      int n = vless->write (&p->flow, p->request + p->sent, vec_len (p->request) - p->sent);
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
  p->closing = 1; /* xh_release returns the stream credit. */
  vless->close (handle);
  p->session = SESSION_INVALID_HANDLE;
  finish (p, status > 0 ? PROBE_HTTP : PROBE_FAILED, status);
}

static u32
dispatch (probe_t *p)
{
  if (p->proxy)
    {
      if (vless->open (&p->endpoint, p - jobs, proxy_io, (u32) (u64) (p->deadline * 1000) ?: 1,
		       &p->dial))
	finish (p, PROBE_LOCAL_ERROR, 0);
      return DISPATCH_DONE;
    }
  if (!p->address.as_u32 && !p->stream_outbound)
    {
      mihomo_dns_result_t result;
      int rv = mihomo_main.dns_resolve_slot ?
		 mihomo_main.dns_resolve_slot (vlib_get_main (), 0, p->host, &result,
					       &dns_slots[p - jobs]) :
		 VNET_API_ERROR_FEATURE_DISABLED;
      if (rv || result.state == MIHOMO_DNS_STATE_MISSING)
	{
	  finish (
	    p, rv && rv != VNET_API_ERROR_NO_MATCHING_INTERFACE ? PROBE_LOCAL_ERROR : PROBE_FAILED,
	    0);
	  return DISPATCH_DONE;
	}
      if (result.state == MIHOMO_DNS_STATE_PENDING)
	{
	  clib_atomic_fetch_or (&dns_waiters, 1u << (p - jobs));
	  return DISPATCH_DNS;
	}
      p->address = result.address;
    }
  vnet_connect_args_t a = { .app_index = app_index,
			    .api_context = p - jobs,
			    .sep_ext = SESSION_ENDPOINT_CFG_NULL };
  a.sep.is_ip4 = 1;
  /* Session needs a concrete peer even for a remotely resolved target.
     The stream copies the name before the endpoint extensions expire. */
  a.sep.ip.ip4 = p->address.as_u32 ? p->address : p->endpoint.ip.ip4;
  a.sep.port = clib_host_to_net_u16 (p->port);
  a.sep.transport_proto = TRANSPORT_PROTO_HTTP;
  a.sep.transport_flags |= TRANSPORT_CFG_F_BOUNDED_CONNECT;
  transport_endpt_ext_cfg_t *ext;
  if (p->tls)
    {
      a.sep_ext.flags = SESSION_ENDPT_CFG_F_SECURE;
      ext = session_endpoint_add_ext_cfg (&a.sep_ext, TRANSPORT_ENDPT_EXT_CFG_CRYPTO,
					  sizeof (transport_endpt_crypto_cfg_t));
      transport_endpt_crypto_cfg_t *c = &ext->crypto;
      c->crypto_engine = CRYPTO_ENGINE_OPENSSL;
      c->tls_profile_index = ~0;
      c->verify_cfg = TLS_VERIFY_F_PEER | TLS_VERIFY_F_HOSTNAME | TLS_VERIFY_F_HOSTNAME_STRICT;
      c->alpn_protos[0] = TLS_ALPN_PROTO_HTTP_1_1;
      clib_memcpy_fast (c->hostname, p->host, sizeof (p->host));
      if (p->stream_outbound)
	{
	  ext = session_endpoint_add_ext_cfg (&a.sep_ext, TRANSPORT_ENDPT_EXT_CFG_STREAM,
					      sizeof (transport_endpt_stream_cfg_t));
	  ext->stream.protocol = stream_proto ();
	  ext->stream.context = p->stream_outbound;
	  ext->stream.flags = MIHOMO_STREAM_PROBE;
	  if (!p->address.as_u32)
	    ext->stream.flags |= MIHOMO_STREAM_USE_HOSTNAME;
	}
    }
  ext = session_endpoint_add_ext_cfg (&a.sep_ext, TRANSPORT_ENDPT_EXT_CFG_CONNECT_DEADLINE,
				      sizeof (u32));
  ext->opaque = (u32) (u64) (p->deadline * 1000);
  int rv = vnet_connect (&a);
  session_endpoint_free_ext_cfgs (&a.sep_ext);
  if (rv)
    finish (p, mihomo_session_resource_error (rv) ? PROBE_LOCAL_ERROR : PROBE_FAILED, 0);
  else
    p->half_open = a.sh;
  return DISPATCH_DONE;
}

static void
close_owner (probe_t *p)
{
  if (p->session != SESSION_INVALID_HANDLE)
    {
      if (p->proxy)
	vless->cancel (p->dial, p - jobs, p->session);
      else
	{
	  session_t *s = session_get_from_handle_if_valid (p->session);
	  if (s && s->opaque == p - jobs)
	    disconnect (s);
	}
    }
  ack_close (p);
}

/* One pending bit per slot and command. Close pins the slot until the
   owner acknowledges it. */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cache0);
  u32 start, close;
} probe_commands_t;

STATIC_ASSERT (PROBE_LIMIT <= 32, "probe command bitmap");
static probe_commands_t *commands;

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
    {
      u32 next = dispatch (&jobs[slot]);
      clib_atomic_store_rel_n (&jobs[slot].dispatch, next);
    }
  /* A terminal result can be consumed before CL releases dispatch.
     Wake main once per batch without reading any released jobs. */
  if (start && vm->thread_index)
    notify_main ();
  if (!vm->thread_index)
    vlib_process_signal_event (vm, probe_process_node.index, 1, 0);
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

/* DNS slot completion runs on the initiating worker. Configuration flush
   runs on main under the existing publication barrier. */
void
mihomo_probe_dns_done (u32 thread, u32 slot, ip4_address_t address)
{
  if (slot != INDEX_INVALID && thread != transport_cl_thread ())
    return;
  uword i;
  u32 pending = clib_atomic_load_acq_n (&dns_waiters);
  foreach_set_bit_index (i, pending)
    {
      if (slot != INDEX_INVALID && slot != dns_slots[i])
	continue;
      u32 bit = 1u << i;
      if (!(clib_atomic_fetch_and (&dns_waiters, ~bit) & bit))
	continue;
      probe_t *p = jobs + i;
      if (!address.as_u32)
	{
	  clib_atomic_store_rel_n (&p->dispatch, DISPATCH_DONE);
	  finish (p, slot == INDEX_INVALID ? PROBE_LOCAL_ERROR : PROBE_FAILED, 0);
	  continue;
	}
      p->address = address;
      clib_atomic_store_rel_n (&p->dispatch, DISPATCH_QUEUED);
      schedule_owner (p, thread, false);
    }
}

static void
direct_drained (session_t *arg)
{
  u32 index = pointer_to_uword (arg);
  ack_close (&jobs[index]);
}

/* Claim an unstarted command by clearing its bit before CL takes it.
   Once dispatched, owner selection and half-open cleanup need a stable
   view of the Session pools and callback queues. Batch that barrier. */
static void
stop_probe (probe_t *p, u32 state, bool *barrier)
{
  if (clib_atomic_load_acq_n (&p->state))
    return;
  u32 index = p - jobs;
  u32 phase = clib_atomic_load_acq_n (&p->dispatch);
  u32 bit = 1u << index;
  if ((phase == DISPATCH_DNS && (clib_atomic_fetch_and (&dns_waiters, ~bit) & bit)) ||
      (phase == DISPATCH_QUEUED &&
       (clib_atomic_fetch_and (&commands[transport_cl_thread ()].start, ~bit) & bit)))
    {
      clib_atomic_store_rel_n (&p->dispatch, DISPATCH_DONE);
      finish (p, state, 0);
      return;
    }
  if (!*barrier)
    {
      vlib_worker_thread_barrier_sync (vlib_get_main ());
      *barrier = true;
    }
  if (p->state)
    return;
  /* A DNS callback may have requeued this job while main acquired the barrier. */
  clib_atomic_fetch_and (&dns_waiters, ~bit);
  clib_atomic_fetch_and (&commands[transport_cl_thread ()].start, ~bit);
  clib_atomic_store_rel_n (&p->dispatch, DISPATCH_DONE);
  finish (p, state, 0);
  if (p->session != SESSION_INVALID_HANDLE)
    {
      p->closing = 1 + p->proxy;
      schedule_owner (p, session_thread_from_handle (p->session), true);
    }
  else if (p->proxy && p->dial != INDEX_INVALID)
    {
      p->closing = 1;
      vless->cancel (p->dial, index, SESSION_INVALID_HANDLE);
    }
  else if (p->half_open != SESSION_INVALID_HANDLE)
    p->closing = mihomo_http_cancel_connect (app_index, p->half_open, index, direct_drained);
}

static void
retire (probe_t *p)
{
  /* The XHTTP owner tears down crypto on the terminal callback. Keep
     its ticket and flow pinned until the cancellation has drained. */
  if (p->proxy && clib_atomic_load_acq_n (&p->closing))
    return;
  if (p->outbound != INDEX_INVALID)
    {
      if (p->proxy)
	vless->unpin (&p->flow);
      mihomo_outbound_get (p->outbound)->memberships--;
      p->outbound = INDEX_INVALID;
      vlib_stats_set_gauge (completed_stat[p->state], ++completed[p->state]);
      vec_free (p->authority);
      vec_free (p->request);
      clib_memset (&p->flow, 0, sizeof (p->flow));
    }
  if (p->consumed && clib_atomic_load_acq_n (&p->dispatch) != DISPATCH_QUEUED &&
      !clib_atomic_load_acq_n (&p->closing))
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
  if (occupied)
    notify_main ();
  return 0;
}

VL_MSG_API_REAPER_FUNCTION (probe_reap);

static uword
probe_process (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *frame)
{
  while (1)
    {
      f64 now = vlib_time_now (vm), next = CLIB_F64_MAX;
      bool barrier = false;
      probe_t *p;
      vec_foreach (p, jobs)
	{
	  if (!p->id)
	    continue;
	  if (!clib_atomic_load_acq_n (&p->state))
	    {
	      if (!p->consumed && now < p->deadline)
		{
		  next = clib_min (next, p->deadline);
		  continue;
		}
	      stop_probe (p, p->consumed ? PROBE_CANCELLED : PROBE_TIMEOUT, &barrier);
	    }
	  f64 expiry = p->started + p->delay_ms * 0.001 + 60;
	  if (now >= expiry)
	    p->consumed = true;
	  if (!p->consumed)
	    next = clib_min (next, expiry);
	  retire (p);
	}
      if (barrier)
	vlib_worker_thread_barrier_release (vm);
      if (next == CLIB_F64_MAX)
	vlib_process_wait_for_event (vm);
      else
	vlib_process_wait_for_event_or_clock (vm, clib_max (0.001, next - now));
      vlib_process_get_events (vm, 0);
    }
  return 0;
}

VLIB_REGISTER_NODE (probe_process_node, static) = {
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
  p->dial = INDEX_INVALID;
  p->tls = mp->tls;
  p->proxy = ob->action == MIHOMO_ACTION_SESSION && !p->tls;
  p->port = mp->port;
  clib_memcpy_fast (&p->address, mp->address, sizeof (p->address));
  clib_memcpy_fast (p->host, mp->host, sizeof (p->host));
  clib_memcpy_fast (p->path, mp->path, sizeof (p->path));
  if (!p->address.as_u32)
    inet_pton (AF_INET, p->host, &p->address);
  if (p->tls && ob->action == MIHOMO_ACTION_SESSION)
    {
      if (!stream_proto || !ob->dpo.dpoi_index)
	return VNET_API_ERROR_UNSUPPORTED;
      p->stream_outbound = ob->dpo.dpoi_index;
    }
  int rv = 0;
  if (ob->action == MIHOMO_ACTION_SESSION)
    rv = vless->prepare (mp->outbound, p->proxy ? &p->flow : 0, &p->endpoint, &p->address,
			 clib_host_to_net_u16 (p->port), p->address.as_u32 ? 0 : p->host);
  if (!rv && !p->proxy && app_index == APP_INVALID_INDEX)
    {
      /* transport_reserve_client can grow every worker's Session pool. */
      vlib_main_t *vm = vlib_get_main ();
      vlib_worker_thread_barrier_sync (vm);
      rv = attach_direct ();
      vlib_worker_thread_barrier_release (vm);
    }
  if (rv)
    return rv;
  p->authority = format (0, "%s", p->host);
  if (p->port != (p->tls ? 443 : 80))
    p->authority = format (p->authority, ":%u", p->port);
  if (p->proxy)
    p->request = format (0, "HEAD %s HTTP/1.1\r\nHost: %v\r\nConnection: close\r\n\r\n", p->path,
			 p->authority);
  p->id = mp->id;
  p->client = mp->client_index;
  p->outbound = *index;
  ob->memberships++;
  p->started = vlib_time_now (vlib_get_main ());
  p->deadline = p->started + mp->timeout_ms * 0.001;
  p->dispatch = DISPATCH_QUEUED;
  peak = clib_max (peak, occupied + 1);
  vlib_stats_set_gauge (current_stat, ++occupied);
  vlib_stats_set_gauge (peak_stat, peak);
  schedule_owner (p, transport_cl_thread (), false);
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
      bool barrier = false;
      stop_probe (p, PROBE_CANCELLED, &barrier);
      if (barrier)
	vlib_worker_thread_barrier_release (vlib_get_main ());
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
  /* finish publishes the result after the last use of the request.
     Outstanding CL/close acknowledgements separately pin the slot. */
  u32 state = p ? clib_atomic_load_acq_n (&p->state) : 0;
  u16 status = state ? p->status : 0;
  u32 delay = state ? p->delay_ms : 0;
  if (state)
    {
      p->consumed = true;
      retire (p);
    }
  REPLY_MACRO2_END (VL_API_MIHOMO_PROBE_GET_REPLY, ({
		      rmp->state = state;
		      rmp->status = status;
		      rmp->delay_ms = delay;
		    }));
}

static void
vl_api_mihomo_group_usage_dump_t_handler (vl_api_mihomo_group_usage_dump_t *mp)
{
  vl_api_registration_t *rp = vl_api_client_index_to_registration (mp->client_index);
  vl_api_mihomo_group_usage_details_t *rmp;
  if (!rp)
    return;
  u64 now = 1 + (u64) (vlib_time_now (vlib_get_main ()) * 1000);
  u32 context = mp->context;
  mihomo_group_t *group;
  pool_foreach (group, mihomo_main.groups)
    {
      u64 last = 0;
      mihomo_cursor_t *cursor;
      vec_foreach (cursor, group->cursors)
	{
	  u64 used = clib_atomic_load_relax_n (&cursor->last_used_ms);
	  last = clib_max (last, used);
	}
      REPLY_MACRO_DETAILS5_END (VL_API_MIHOMO_GROUP_USAGE_DETAILS, vec_len (group->name), rp,
				context, ({
				  rmp->idle_ms = last ? now - clib_min (last, now) : ~0ULL;
				  vl_api_vec_to_api_string (group->name, &rmp->name);
				}));
    }
}

#include <mihomo/mihomo_probe.api.c>

static clib_error_t *
probe_init (vlib_main_t *vm)
{
  stream_proto = vlib_get_plugin_symbol ("mihomo_session_plugin.so", "mihomo_session_stream_proto");
  vless = vlib_get_plugin_symbol ("mihomo_vless_plugin.so", "mihomo_vless_probe");
  current_stat = vlib_stats_add_gauge ("/mihomo/probe/current");
  peak_stat = vlib_stats_add_gauge ("/mihomo/probe/peak");
  full_stat = vlib_stats_add_gauge ("/mihomo/probe/allocation-failures");
  const char *names[] = { "", "http", "failed", "timeout", "cancelled", "local-error" };
  for (u32 i = 1; i < ARRAY_LEN (names); i++)
    completed_stat[i] = vlib_stats_add_gauge ("/mihomo/probe/%s", names[i]);
  return 0;
}

VLIB_INIT_FUNCTION (probe_init);

static clib_error_t *
probe_api_init (vlib_main_t *vm)
{
  probe_base = setup_message_id_table ();
  vl_api_set_msg_thread_safe (vlibapi_get_main (), probe_base + VL_API_MIHOMO_GROUP_USAGE_DUMP, 1);
  vl_api_set_msg_thread_safe (vlibapi_get_main (), probe_base + VL_API_MIHOMO_PROBE_START, 1);
  vl_api_set_msg_thread_safe (vlibapi_get_main (), probe_base + VL_API_MIHOMO_PROBE_CANCEL, 1);
  vl_api_set_msg_thread_safe (vlibapi_get_main (), probe_base + VL_API_MIHOMO_PROBE_GET, 1);
  return 0;
}

VLIB_API_INIT_FUNCTION (probe_api_init);
