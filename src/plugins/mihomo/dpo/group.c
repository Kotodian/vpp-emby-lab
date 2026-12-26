/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo/dpo/forward.h>

static void
mihomo_group_lock (dpo_id_t *dpo)
{
  mihomo_main.groups[dpo->dpoi_index].locks++;
}

static void
mihomo_group_unlock (dpo_id_t *dpo)
{
  mihomo_main.groups[dpo->dpoi_index].locks--;
}

static u8 *
format_mihomo_group (u8 *s, va_list *args)
{
  u32 id = va_arg (*args, u32);
  u32 indent = va_arg (*args, u32);
  mihomo_group_t *group = pool_elt_at_index (mihomo_main.groups, id);
  return format (s, "mihomo-group[%u] %v %U", id, group->name, format_dpo_id, &group->next, indent);
}

VLIB_NODE_FN (mihomo_group_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return mihomo_flow_forward (vm, node, frame);
}

VLIB_REGISTER_NODE (mihomo_group_node) = {
  .name = "mihomo-group-ip4",
  .format_trace = format_mihomo_trace,
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_next_nodes = MIHOMO_N_NEXT,
  .next_nodes = { [MIHOMO_NEXT_DROP] = "ip4-drop", [MIHOMO_NEXT_SFDP] = "sfdp-lookup-ip4" },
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
