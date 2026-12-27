/* SPDX-License-Identifier: Apache-2.0 */

#include <vnet/plugin/plugin.h>
#include <vlib/unix/plugin.h>
#include <vpp/app/version.h>
#include <mihomo_session/pair.h>
#include <vnet/tcp/tcp_types.h>
#include <vnet/tcp/tcp_inlines.h>
#include <vnet/udp/udp.h>

mihomo_session_main_t mihomo_session_main = {
  .listener = SESSION_INVALID_HANDLE,
  .udp_listener = SESSION_INVALID_HANDLE,
  .app_index = APP_INVALID_INDEX,
};

static int
ingress_attach (void)
{
  mihomo_session_main_t *sm = &mihomo_session_main;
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
    .session_cb_vft = &mihomo_session_callbacks,
    .options = options,
  };
  int rv = vnet_application_attach (&attach);
  vec_free (attach.name);
  if (rv)
    return rv;

  /* Only the policy node delivers packets to these port-zero listeners. */
  vnet_listen_args_t args = { .app_index = attach.app_index, .sep_ext = SESSION_ENDPOINT_CFG_NULL };
  args.sep.is_ip4 = 1;
  session_handle_t handles[2];
  for (u32 proto = TRANSPORT_PROTO_TCP; proto <= TRANSPORT_PROTO_UDP; proto++)
    {
      args.sep.transport_proto = proto;
      args.sep_ext.transport_flags = proto == TRANSPORT_PROTO_UDP ? TRANSPORT_CFG_F_CONNECTED : 0;
      if ((rv = vnet_listen (&args)))
	{
	  vnet_app_detach_args_t detach = { .app_index = attach.app_index, .api_client_index = ~0 };
	  vnet_application_detach (&detach);
	  return rv;
	}
      handles[proto] =
	session_handle (app_listener_get_session (app_listener_get_w_handle (args.handle)));
    }

  sm->app_index = attach.app_index;
  sm->listener = handles[TRANSPORT_PROTO_TCP];
  sm->udp_listener = handles[TRANSPORT_PROTO_UDP];
  pair_init ();
  return 0;
}

/* DPO indices are one based. The barrier protects registry growth.
   Preserve passive names until the last DPO unlock so a late binding
   cannot silently change their meaning. */
static session_outbound_t *
lookup_outbound (const char *name, bool create)
{
  mihomo_session_main_t *sm = &mihomo_session_main;
  uword *index = hash_get_mem (sm->outbound_by_name, name);
  if (index)
    return pool_elt_at_index (sm->outbounds, *index);
  if (!create)
    return 0;

  if (!sm->outbound_by_name)
    sm->outbound_by_name = hash_create_string (0, sizeof (uword));
  session_outbound_t *ob;
  pool_get_aligned_zero (sm->outbounds, ob, CLIB_CACHE_LINE_BYTES);
  ob->name = (char *) format (0, "%s%c", name, 0);
  hash_set_mem (sm->outbound_by_name, ob->name, ob - sm->outbounds);
  ingress_worker_t *w;
  vec_foreach (w, sm->workers)
    vec_validate_aligned (w->outbound_refs, ob - sm->outbounds, CLIB_CACHE_LINE_BYTES);
  return ob;
}

static void
free_outbound (session_outbound_t *ob)
{
  hash_unset_mem (mihomo_session_main.outbound_by_name, ob->name);
  vec_free (ob->name);
  pool_put (mihomo_session_main.outbounds, ob);
}

__clib_export int
mihomo_session_register_outbound (const char *name, mihomo_session_connect_fn *connect_fn)
{
  if (!name || !*name || !connect_fn || mihomo_session_main.listener != SESSION_INVALID_HANDLE)
    return -1;
  if (lookup_outbound (name, false))
    return -1;
  lookup_outbound (name, true)->connect_fn = connect_fn;
  return 0;
}

__clib_export int
mihomo_session_set_stream (const char *name, const mihomo_stream_vft_t *vft, u32 config)
{
  if (!name || !*name || !vlib_thread_is_main_w_barrier ())
    return VNET_API_ERROR_INVALID_VALUE;
  session_outbound_t *ob = lookup_outbound (name, vft != 0);
  if (!ob)
    return 0;
  if ((!vft && ob->dialer) || ob->connect_fn || (ob->locks && (!vft || !ob->stream)) ||
      (ob->stream && (ob->config != config || (vft && vft != ob->stream))) ||
      pair_uses_outbound (ob - mihomo_session_main.outbounds + 1))
    return VNET_API_ERROR_RSRC_IN_USE;
  ob->stream = vft;
  ob->config = config;
  if (!vft)
    free_outbound (ob);
  return 0;
}

static void
ingress_lock (dpo_id_t *dpo)
{
  mihomo_session_main.outbounds[dpo->dpoi_index - 1].locks++;
}

static void
ingress_unlock (dpo_id_t *dpo)
{
  session_outbound_t *ob = &mihomo_session_main.outbounds[dpo->dpoi_index - 1];
  if (!--ob->locks && !ob->stream && !ob->connect_fn)
    free_outbound (ob);
}

static u8 *
format_ingress (u8 *s, va_list *args)
{
  return format (s, "mihomo-session-ip4");
}

static int
direct_connect (vnet_connect_args_t *args, const ip4_address_t *target, u16 port)
{
  args->sep.ip.ip4 = *target;
  args->sep.port = port;
  args->sep.fib_index = 0;
  return vnet_connect (args);
}

__clib_export int
mihomo_session_get_dpo_by_name (dpo_id_t *parent, const u8 *name)
{
  mihomo_session_main_t *sm = &mihomo_session_main;
  if (!session_main_is_enabled ())
    return VNET_API_ERROR_FEATURE_DISABLED;
  if (!sm->local_accept)
    return VNET_API_ERROR_UNSUPPORTED;
  if (sm->listener == SESSION_INVALID_HANDLE && ingress_attach ())
    return VNET_API_ERROR_INIT_FAILED;
  session_outbound_t *ob = lookup_outbound ((const char *) name, true);
  /* Empty names are reserved for ingress pending Host/SNI selection. */
  if (!name[0])
    ob->connect_fn = direct_connect;
  u32 index = ob - sm->outbounds + 1;
  dpo_set (parent, sm->ingress_type, DPO_PROTO_IP4, index);
  return 0;
}

enum
{
  NEXT_DROP,
  NEXT_LISTEN,
  NEXT_TCP,
  NEXT_UDP,
};

/* Only packet-stream adapters receive distinct client and target tuples.
   Native UDP and tunnel codecs use the client destination directly. */
__clib_export bool
mihomo_session_mapped_udp (u32 outbound)
{
  mihomo_session_main_t *sm = &mihomo_session_main;
  if (!sm->udp_target || !outbound || pool_is_free_index (sm->outbounds, outbound - 1))
    return false;
  session_outbound_t *ob = &sm->outbounds[outbound - 1];
  const mihomo_dgram_vft_t *dg = ob->stream ? ob->stream->datagram : 0;
  return dg && dg->open && (!dg->enabled || dg->enabled (ob->config));
}

static_always_inline u16
ingress_udp (vlib_main_t *vm, vlib_buffer_t *b, ip4_header_t *ip, u32 index, u32 outbound)
{
  udp_header_t *udp = ip4_next_header (ip);
  if (udp->checksum && ip4_tcp_udp_compute_checksum (vm, b, ip))
    return NEXT_DROP;
  u8 result = SESSION_LOOKUP_RESULT_NONE;
  transport_connection_t *tc =
    session_lookup_connection_wt4 (0, &ip->dst_address, &ip->src_address, udp->dst_port,
				   udp->src_port, TRANSPORT_PROTO_UDP, vm->thread_index, &result);
  if (result != SESSION_LOOKUP_RESULT_NONE)
    return NEXT_DROP;
  if (!tc)
    {
      session_t *ls = session_get_from_handle_if_valid (mihomo_session_main.udp_listener);
      if (!ls || !pair_reserve (index, ip, outbound))
	return NEXT_DROP;
      udp_connection_t *uc = udp_accept_transparent_ip4 (ls->connection_index, ip);
      if (!uc)
	{
	  pair_unreserve (index);
	  return NEXT_DROP;
	}
      tc = &uc->connection;
    }
  if (tc->thread_index != vm->thread_index ||
      !(udp_connection_from_transport (tc)->cfg_flags & UDP_CFG_F_TRANSPARENT))
    return NEXT_DROP;
  session_t *s = session_get (tc->s_index, vm->thread_index);
  if (s->listener_handle != mihomo_session_main.udp_listener || !pair_bind (index, s))
    return NEXT_DROP;
  vlib_buffer_advance (b, sizeof (*ip) + sizeof (*udp));
  vnet_buffer (b)->udp.session_handle = session_handle (s);
  return NEXT_UDP;
}

static_always_inline u16
ingress_next (vlib_main_t *vm, vlib_buffer_t *b)
{
  mihomo_session_main_t *sm = &mihomo_session_main;
  ip4_header_t *ip = vlib_buffer_get_current (b);
  if (!session_main_is_enabled () ||
      sfdp_direction_from_flow_index (b->flow_id) != SFDP_FLOW_FORWARD)
    return NEXT_DROP;

  /* TCP lookup reuses the buffer opaque union containing the DPO index. */
  u32 outbound = vnet_buffer (b)->ip.adj_index[VLIB_TX];
  if (PREDICT_FALSE (!outbound || pool_is_free_index (sm->outbounds, outbound - 1)))
    return NEXT_DROP;
  session_outbound_t *ob = &sm->outbounds[outbound - 1];
  if (ob->stream)
    {
      const mihomo_dgram_vft_t *dgram = ob->stream->datagram;
      if (ip->protocol == IP_PROTOCOL_UDP)
	{
	  if (!dgram || (dgram->enabled && !dgram->enabled (ob->config)))
	    return NEXT_DROP;
	}
      else if (!ob->stream->open && !ob->stream->tcp)
	return NEXT_DROP;
    }
  if (!ob->stream && !ob->connect_fn)
    outbound = 0;
  /* The group validated the headers before SFDP. Restore the Session
     lookup context after SFDP's use of the buffer opaque union. */
  vnet_buffer (b)->ip.fib_index = 0;
  vnet_buffer (b)->ip.rx_sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX];
  u32 index = sfdp_session_from_flow_index (b->flow_id);
  if (ip->protocol == IP_PROTOCOL_UDP)
    return ingress_udp (vm, b, ip, index, outbound);
  if (ip->protocol != IP_PROTOCOL_TCP || ip4_tcp_udp_compute_checksum (vm, b, ip))
    return NEXT_DROP;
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
      if (s->listener_handle != sm->listener || !pair_bind (index, s))
	return NEXT_DROP;
      vnet_buffer (b)->tcp.connection_index = tc->c_c_index;
      return NEXT_TCP;
    }

  tcp_header_t *tcp = ip4_next_header (ip);
  if ((tcp->flags & (TCP_FLAG_SYN | TCP_FLAG_ACK | TCP_FLAG_FIN | TCP_FLAG_RST)) != TCP_FLAG_SYN)
    return NEXT_DROP;
  session_t *ls = session_get_from_handle_if_valid (sm->listener);
  if (!ls || ls->session_state != SESSION_STATE_LISTENING || !pair_reserve (index, ip, outbound))
    return NEXT_DROP;
  vnet_buffer (b)->tcp.connection_index = ls->connection_index;
  vnet_buffer (b)->tcp.flags = TCP_STATE_LISTEN;
  return NEXT_LISTEN;
}

#define NSTAGES 3
static_always_inline void
stage0 (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b)
{
  vlib_prefetch_buffer_header (b, STORE);
}

static_always_inline void
stage1 (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b)
{
  vlib_prefetch_buffer_data (b, LOAD);
}

static_always_inline u16
last_stage (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b)
{
  u16 next = ingress_next (vm, b);
  if (next == NEXT_DROP)
    b->error = node->errors[0];
  return next;
}

#include <vnet/pipeline.h>

VLIB_NODE_FN (mihomo_session_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return dispatch_pipeline (vm, node, frame);
}

static char *errors[] = { "Invalid transport packet or unavailable session" };

VLIB_REGISTER_NODE (mihomo_session_node) = {
  .name = "mihomo-session-ip4",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ARRAY_LEN (errors),
  .error_strings = errors,
  .n_next_nodes = 4,
  .next_nodes = {
    [NEXT_DROP] = "error-drop",
    [NEXT_LISTEN] = "tcp4-listen",
    [NEXT_TCP] = "tcp4-input-nolookup",
    [NEXT_UDP] = "udp4-input-nolookup",
  },
};

static clib_error_t *
show_ingress (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  mihomo_session_main_t *sm = &mihomo_session_main;
  vlib_cli_output (vm, "listener %s",
		   sm->listener == SESSION_INVALID_HANDLE ? "inactive" : "active");
  for (u32 i = 0; i < vec_len (sm->workers); i++)
    {
      pair_show (vm, i);
      session_t *s;
      pool_foreach (s, session_main_get_worker (i)->sessions)
	{
	  if (s->session_state != SESSION_STATE_READY ||
	      (s->listener_handle != sm->listener && s->listener_handle != sm->udp_listener))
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
    .dv_lock = ingress_lock,
    .dv_unlock = ingress_unlock,
    .dv_format = format_ingress,
  };
  static const char *const ip4_nodes[] = { "mihomo-session-ip4", 0 };
  static const char *const *const nodes[DPO_PROTO_NUM] = { [DPO_PROTO_IP4] = ip4_nodes };
  mihomo_session_main_t *sm = &mihomo_session_main;
  sm->sniff_prepare = vlib_get_plugin_symbol ("mihomo_plugin.so", "mihomo_sniff_prepare");
  sm->flow_decide = vlib_get_plugin_symbol ("mihomo_plugin.so", "mihomo_sniff_decide");
  sm->udp_target = vlib_get_plugin_symbol ("mihomo_plugin.so", "mihomo_fakeip_udp_target");
  sm->flow_domain = vlib_get_plugin_symbol ("mihomo_plugin.so", "mihomo_fakeip_flow_domain");
  sm->local_accept =
    vlib_get_plugin_symbol ("sfdp_services_plugin.so", "sfdp_tcp_check_local_accept");
  sm->ingress_type = dpo_register_new_type (&vft, nodes);
  return 0;
}

VLIB_INIT_FUNCTION (ingress_init) = {
  .runs_after = VLIB_INITS ("fib_module_init"),
};

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Mihomo transparent IPv4 ingress",
};
