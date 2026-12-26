/* SPDX-License-Identifier: Apache-2.0 */

#include <vnet/plugin/plugin.h>
#include <vlib/unix/plugin.h>
#include <vnet/sfdp/sfdp.h>
#include <vpp/app/version.h>
#include <vnet/session/application.h>
#include <vnet/session/application_interface.h>
#include <vnet/tcp/tcp_types.h>
#include <vnet/tcp/tcp_inlines.h>

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u64 accepted;
  u64 released;
} ingress_worker_t;

static ingress_worker_t *workers;
static session_handle_t listener = SESSION_INVALID_HANDLE;
static u32 app_index;
static dpo_type_t ingress_type;
static int (*local_accept) (u32 index);

/* The Session opaque word carries the SFDP slot and low generation bits
   across the asynchronous accept callback. Reserve the top bit for cleanup. */
#define INGRESS_ACCEPTED (1u << 31)

static_always_inline u32
ingress_binding (u32 index, sfdp_session_t *flow)
{
  return (index | ((u64) flow->session_version << sfdp_main.log2_sessions)) & ~INGRESS_ACCEPTED;
}

static int
ingress_accept (session_t *s)
{
  ingress_worker_t *w = &workers[s->thread_index];
  ASSERT (s->thread_index == vlib_get_thread_index ());
  u32 index = s->opaque & (sfdp_num_sessions () - 1);
  sfdp_session_t *flow = sfdp_session_at_index_if_valid (index);
  if (!flow || flow->owning_thread_index != s->thread_index ||
      s->opaque != ingress_binding (index, flow) || local_accept (index))
    return -1;
  w->accepted++;
  s->opaque |= INGRESS_ACCEPTED;
  s->session_state = SESSION_STATE_READY;
  return 0;
}

static void
ingress_close (session_t *s)
{
  vnet_disconnect_args_t args = { .handle = session_handle (s), .app_index = app_index };
  vnet_disconnect_session (&args);
}

static void
ingress_cleanup (session_t *s, session_cleanup_ntf_t ntf)
{
  if (ntf == SESSION_CLEANUP_SESSION && (s->opaque & INGRESS_ACCEPTED))
    workers[s->thread_index].released++;
}

static int
ingress_rx (session_t *s)
{
  /* Keep the original bytes in the bounded receive FIFO for inspection. */
  svm_fifo_unset_event (s->rx_fifo);
  return 0;
}

static int
ingress_connected (u32 wrk, u32 opaque, session_t *s, session_error_t error)
{
  return -1; /* Passive opens only. */
}

static int
ingress_segment (u32 wrk, u64 handle)
{
  return 0;
}

static session_cb_vft_t callbacks = {
  .add_segment_callback = ingress_segment,
  .del_segment_callback = ingress_segment,
  .session_accept_callback = ingress_accept,
  .session_connected_callback = ingress_connected,
  .session_disconnect_callback = ingress_close,
  .session_reset_callback = ingress_close,
  .session_cleanup_callback = ingress_cleanup,
  .builtin_app_rx_callback = ingress_rx,
};

static int
ingress_attach (void)
{
  u64 options[APP_OPTIONS_N_OPTIONS] = {
    [APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN,
    [APP_OPTIONS_SEGMENT_SIZE] = 16 << 20,
    [APP_OPTIONS_ADD_SEGMENT_SIZE] = 16 << 20,
    [APP_OPTIONS_RX_FIFO_SIZE] = 64 << 10,
    [APP_OPTIONS_TX_FIFO_SIZE] = 64 << 10,
  };
  vnet_app_attach_args_t attach = {
    .api_client_index = ~0,
    .name = format (0, "mihomo-session"),
    .session_cb_vft = &callbacks,
    .options = options,
  };
  int rv = vnet_application_attach (&attach);
  vec_free (attach.name);
  if (rv)
    return rv;

  /* A port-zero listener supplies the parent for explicit tcp4-listen
     delivery. No global interception feature is enabled. */
  vnet_listen_args_t args = { .app_index = attach.app_index, .sep_ext = SESSION_ENDPOINT_CFG_NULL };
  args.sep.is_ip4 = 1;
  args.sep.transport_proto = TRANSPORT_PROTO_TCP;
  if ((rv = vnet_listen (&args)))
    {
      vnet_app_detach_args_t detach = { .app_index = attach.app_index, .api_client_index = ~0 };
      vnet_application_detach (&detach);
      return rv;
    }

  app_index = attach.app_index;
  listener = session_handle (app_listener_get_session (app_listener_get_w_handle (args.handle)));
  vec_validate_aligned (workers, vlib_get_n_threads () - 1, CLIB_CACHE_LINE_BYTES);
  return 0;
}

/* The singleton lives with the application. Outbounds and groups hold
   ordinary stacked DPO references, including while SFDP pins an old path. */
static void
ingress_ref (dpo_id_t *dpo)
{
}

static u8 *
format_ingress (u8 *s, va_list *args)
{
  return format (s, "mihomo-session-ip4");
}

__clib_export int
mihomo_session_get_dpo (dpo_id_t *parent)
{
  if (!session_main_is_enabled ())
    return VNET_API_ERROR_FEATURE_DISABLED;
  if (!local_accept)
    local_accept =
      vlib_get_plugin_symbol ("sfdp_services_plugin.so", "sfdp_tcp_check_local_accept");
  if (!local_accept)
    return VNET_API_ERROR_UNSUPPORTED;
  if (listener == SESSION_INVALID_HANDLE && ingress_attach ())
    return VNET_API_ERROR_INIT_FAILED;
  dpo_set (parent, ingress_type, DPO_PROTO_IP4, 0);
  return 0;
}

enum
{
  NEXT_DROP,
  NEXT_LISTEN,
  NEXT_TCP,
};

static_always_inline u16
ingress_next (vlib_main_t *vm, vlib_buffer_t *b)
{
  ip4_header_t *ip = vlib_buffer_get_current (b);
  if (ip->protocol != IP_PROTOCOL_TCP || !session_main_is_enabled () ||
      sfdp_direction_from_flow_index (b->flow_id) != SFDP_FLOW_FORWARD ||
      ip4_tcp_udp_compute_checksum (vm, b, ip))
    return NEXT_DROP;

  /* The group validated the headers before SFDP. Restore the Session
     lookup context after SFDP's use of the buffer opaque union. */
  vnet_buffer (b)->ip.fib_index = 0;
  vnet_buffer (b)->ip.rx_sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX];
  u32 error = 0;
  tcp_connection_t *tc = tcp_input_lookup_buffer (b, vm->thread_index, &error, 1, 0);
  if (error)
    return NEXT_DROP;
  if (tc)
    {
      if (tc->state == TCP_STATE_LISTEN || tc->state == TCP_STATE_SYN_SENT ||
	  tc->c_thread_index != vm->thread_index || tc->c_s_index == SESSION_INVALID_INDEX)
	return NEXT_DROP;
      session_t *s = session_get (tc->c_s_index, vm->thread_index);
      if (s->listener_handle != listener)
	return NEXT_DROP;
      u32 index = sfdp_session_from_flow_index (b->flow_id);
      u32 binding = ingress_binding (index, sfdp_session_at_index (index));
      if (tc->state == TCP_STATE_SYN_RCVD && s->session_state == SESSION_STATE_CREATED)
	s->opaque = binding;
      else if ((s->opaque & ~INGRESS_ACCEPTED) != binding)
	return NEXT_DROP;
      vnet_buffer (b)->tcp.connection_index = tc->c_c_index;
      return NEXT_TCP;
    }

  tcp_header_t *tcp = ip4_next_header (ip);
  if ((tcp->flags & (TCP_FLAG_SYN | TCP_FLAG_ACK | TCP_FLAG_FIN | TCP_FLAG_RST)) != TCP_FLAG_SYN)
    return NEXT_DROP;
  session_t *ls = session_get_from_handle_if_valid (listener);
  if (!ls || ls->session_state != SESSION_STATE_LISTENING)
    return NEXT_DROP;
  vnet_buffer (b)->tcp.connection_index = ls->connection_index;
  vnet_buffer (b)->tcp.flags = TCP_STATE_LISTEN;
  return NEXT_LISTEN;
}

VLIB_NODE_FN (mihomo_session_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 *from = vlib_frame_vector_args (frame);
  u16 nexts[VLIB_FRAME_SIZE];
  vlib_buffer_t *buffers[VLIB_FRAME_SIZE];
  vlib_get_buffers (vm, from, buffers, frame->n_vectors);
  for (u32 i = 0; i < frame->n_vectors; i++)
    {
      nexts[i] = ingress_next (vm, buffers[i]);
      if (nexts[i] == NEXT_DROP)
	buffers[i]->error = node->errors[0];
    }
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

static char *errors[] = { "Invalid TCP packet or unavailable session" };

VLIB_REGISTER_NODE (mihomo_session_node) = {
  .name = "mihomo-session-ip4",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ARRAY_LEN (errors),
  .error_strings = errors,
  .n_next_nodes = 3,
  .next_nodes = {
    [NEXT_DROP] = "error-drop",
    [NEXT_LISTEN] = "tcp4-listen",
    [NEXT_TCP] = "tcp4-input-nolookup",
  },
};

static clib_error_t *
show_ingress (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  vlib_cli_output (vm, "listener %s", listener == SESSION_INVALID_HANDLE ? "inactive" : "active");
  for (u32 i = 0; i < vec_len (workers); i++)
    {
      ingress_worker_t *w = &workers[i];
      vlib_cli_output (vm, "thread %u accepted %llu released %llu", i, w->accepted, w->released);
      session_t *s;
      pool_foreach (s, session_main_get_worker (i)->sessions)
	{
	  if (s->session_state != SESSION_STATE_READY || s->listener_handle != listener ||
	      s->session_type != session_type_from_proto_and_ip (TRANSPORT_PROTO_TCP, 1))
	    continue;
	  transport_connection_t *tc = session_get_transport (s);
	  vlib_cli_output (vm, "thread %u session %u client %U:%u target %U:%u", i,
			   s->session_index, format_ip4_address, &tc->rmt_ip.ip4,
			   clib_net_to_host_u16 (tc->rmt_port), format_ip4_address, &tc->lcl_ip.ip4,
			   clib_net_to_host_u16 (tc->lcl_port));
	}
    }
  return 0;
}

VLIB_CLI_COMMAND (show_ingress_command, static) = {
  .path = "show mihomo session",
  .short_help = "show mihomo session",
  .function = show_ingress,
};

static clib_error_t *
ingress_init (vlib_main_t *vm)
{
  static const dpo_vft_t vft = {
    .dv_lock = ingress_ref,
    .dv_unlock = ingress_ref,
    .dv_format = format_ingress,
  };
  static const char *const ip4_nodes[] = { "mihomo-session-ip4", 0 };
  static const char *const *const nodes[DPO_PROTO_NUM] = { [DPO_PROTO_IP4] = ip4_nodes };
  ingress_type = dpo_register_new_type (&vft, nodes);
  return 0;
}

VLIB_INIT_FUNCTION (ingress_init) = {
  .runs_after = VLIB_INITS ("fib_module_init"),
};

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Mihomo transparent TCP ingress",
};
