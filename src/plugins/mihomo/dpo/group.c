/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo/dpo/forward.h>
#include <vnet/ip/ip.h>
#include <vnet/tcp/tcp_packet.h>
#include <vnet/udp/udp_packet.h>

static void
mihomo_group_lock (dpo_id_t *dpo)
{
  mihomo_group_get (dpo->dpoi_index)->locks++;
}

static void
mihomo_group_unlock (dpo_id_t *dpo)
{
  mihomo_group_t *group = mihomo_group_get (dpo->dpoi_index);
  ASSERT (group->locks > 0);
  group->locks--;
}

static u8 *
format_mihomo_group (u8 *s, va_list *args)
{
  index_t id = va_arg (*args, index_t);
  u32 indent = va_arg (*args, u32);
  mihomo_group_t *group = mihomo_group_get (id);
  return format (s, "mihomo-group[%u] %v %U", id, group->name, format_dpo_id, &group->next, indent);
}

static bool
valid_transport (vlib_buffer_t *b, ip4_header_t *ip)
{
  u32 len = clib_net_to_host_u16 (ip->length);
  u32 min_l4 = ip->protocol == IP_PROTOCOL_TCP ? sizeof (tcp_header_t) : sizeof (udp_header_t);
  /* sfdp-tcp-check expects the transport header immediately after the IPv4 header. */
  if (ip4_header_bytes (ip) != sizeof (*ip) || len < sizeof (*ip) + min_l4 ||
      b->current_length < sizeof (*ip) + min_l4)
    return false;
  void *l4 = ip4_next_header (ip);
  if (ip->protocol == IP_PROTOCOL_UDP)
    return clib_net_to_host_u16 (((udp_header_t *) l4)->length) == len - sizeof (*ip);
  u32 bytes = tcp_header_bytes ((tcp_header_t *) l4);
  return bytes >= min_l4 && bytes <= len - sizeof (*ip) &&
	 bytes <= b->current_length - sizeof (*ip);
}

typedef enum
{
  MIHOMO_ERROR_FRAGMENT,
  MIHOMO_ERROR_MALFORMED,
  MIHOMO_ERROR_SERVICES,
  MIHOMO_N_ERROR
} mihomo_error_t;

static char *mihomo_errors[] = {
  [MIHOMO_ERROR_FRAGMENT] = "IPv4 fragment",
  [MIHOMO_ERROR_MALFORMED] = "Invalid or unsupported IPv4 transport header",
  [MIHOMO_ERROR_SERVICES] = "Invalid SFDP tenant or service chain",
};

static_always_inline u16
mihomo_group_next (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b,
		   mihomo_group_t *group)
{
  ip4_header_t *ip = vlib_buffer_get_current (b);
  if (PREDICT_FALSE (b->current_length < sizeof (*ip)))
    goto malformed;
  if (PREDICT_FALSE (ip4_is_fragment (ip)))
    {
      b->error = node->errors[MIHOMO_ERROR_FRAGMENT];
      return MIHOMO_NEXT_DROP;
    }
  if (ip->protocol != IP_PROTOCOL_TCP && ip->protocol != IP_PROTOCOL_UDP)
    goto stateless;
  if (PREDICT_FALSE (!valid_transport (b, ip)))
    goto malformed;

  u32 fib = vnet_buffer (b)->ip.fib_index;
  if (PREDICT_FALSE (fib >= vec_len (mihomo_main.config_by_fib)))
    goto stateless;
  mihomo_fib_config_t *config = &mihomo_main.config_by_fib[fib];
  if (config->mode == MIHOMO_STATELESS)
    goto stateless;
  if (PREDICT_FALSE (config->mode == MIHOMO_INVALID_CHAIN))
    {
      b->error = node->errors[MIHOMO_ERROR_SERVICES];
      return MIHOMO_NEXT_DROP;
    }
  b->flow_id = config->context_id;
  *mihomo_buffer (b) = (mihomo_buffer_opaque_t){
    .sfdp.tenant_index = config->tenant_index,
    .selected = group->selected,
    .ingress_thread = vm->thread_index,
    .source_type = mihomo_main.group_type,
  };
  return MIHOMO_NEXT_SFDP;

stateless:
  /* Transparent delivery requires an SFDP owner and a pinned selection. */
  if (group->selected == INDEX_INVALID ||
      mihomo_outbound_get (group->selected)->action == MIHOMO_ACTION_SESSION)
    {
      b->error = node->errors[MIHOMO_ERROR_SERVICES];
      return MIHOMO_NEXT_DROP;
    }
  vnet_buffer (b)->ip.adj_index[VLIB_TX] = group->next.dpoi_index;
  return group->next.dpoi_next_node;

malformed:
  b->error = node->errors[MIHOMO_ERROR_MALFORMED];
  return MIHOMO_NEXT_DROP;
}

VLIB_NODE_FN (mihomo_group_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 *from = vlib_frame_vector_args (frame);
  u16 nexts[VLIB_FRAME_SIZE];
  vlib_buffer_t *buffers[VLIB_FRAME_SIZE];
  vlib_get_buffers (vm, from, buffers, frame->n_vectors);
  for (u32 i = 0; i < frame->n_vectors; i++)
    {
      vlib_buffer_t *b = buffers[i];
      index_t index = vnet_buffer (b)->ip.adj_index[VLIB_TX];
      mihomo_group_t *group = mihomo_group_get (index);
      mihomo_trace (vm, node, b, index, group->selected);
      nexts[i] = mihomo_group_next (vm, node, b, group);
    }
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (mihomo_group_node) = {
  .name = "mihomo-group-ip4",
  .format_trace = format_mihomo_trace,
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = MIHOMO_N_ERROR,
  .error_strings = mihomo_errors,
  .n_next_nodes = MIHOMO_N_NEXT,
  .next_nodes = { [MIHOMO_NEXT_DROP] = "error-drop", [MIHOMO_NEXT_SFDP] = "sfdp-lookup-ip4" },
};

void
mihomo_group_dpo_init (void)
{
  static const dpo_vft_t vft = {
    .dv_lock = mihomo_group_lock,
    .dv_unlock = mihomo_group_unlock,
    .dv_format = format_mihomo_group,
  };
  static const char *const ip4_nodes[] = { "mihomo-group-ip4", 0 };
  static const char *const *const nodes[DPO_PROTO_NUM] = { [DPO_PROTO_IP4] = ip4_nodes };
  mihomo_main.group_type = dpo_register_new_type (&vft, nodes);
}
