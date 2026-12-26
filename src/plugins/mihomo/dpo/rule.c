/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo/dpo/forward.h>

static void
mihomo_rule_lock (dpo_id_t *dpo)
{
  mihomo_main.rules[dpo->dpoi_index].locks++;
}

static void
mihomo_rule_unlock (dpo_id_t *dpo)
{
  mihomo_rule_t *rule = pool_elt_at_index (mihomo_main.rules, dpo->dpoi_index);
  if (--rule->locks == 0)
    {
      dpo_reset (&rule->next);
      pool_put (mihomo_main.rules, rule);
    }
}

static u8 *
format_mihomo_rule (u8 *s, va_list *args)
{
  u32 id = va_arg (*args, u32);
  u32 indent = va_arg (*args, u32);
  mihomo_rule_t *rule = pool_elt_at_index (mihomo_main.rules, id);
  return format (s, "mihomo-rule[%u] %U", id, format_dpo_id, &rule->next, indent);
}

VLIB_NODE_FN (mihomo_rule_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 *from = vlib_frame_vector_args (frame);
  u16 nexts[VLIB_FRAME_SIZE];
  vlib_buffer_t *buffers[VLIB_FRAME_SIZE];
  vlib_get_buffers (vm, from, buffers, frame->n_vectors);
  for (u32 i = 0; i < frame->n_vectors; i++)
    {
      vlib_buffer_t *b = buffers[i];
      u32 id = vnet_buffer (b)->ip.adj_index[VLIB_TX];
      mihomo_rule_t *rule = &mihomo_main.rules[id];
      /* A handoff can span a control-plane update and pool index reuse. */
      vnet_buffer2 (b)->unused[0] = id;
      vnet_buffer2 (b)->unused[1] = rule->generation;
      mihomo_trace (vm, node, b, id, rule->next.dpoi_index);
      vnet_buffer (b)->ip.adj_index[VLIB_TX] = rule->next.dpoi_index;
      nexts[i] = rule->next.dpoi_next_node;
    }
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (mihomo_rule_node) = {
  .name = "mihomo-rule-ip4",
  .format_trace = format_mihomo_trace,
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
};

void
mihomo_rule_dpo_init (void)
{
  static const dpo_vft_t vft = {
    .dv_lock = mihomo_rule_lock,
    .dv_unlock = mihomo_rule_unlock,
    .dv_format = format_mihomo_rule,
  };
  static const char *const ip4_nodes[] = { "mihomo-rule-ip4", 0 };
  static const char *const *const nodes[DPO_PROTO_NUM] = { [DPO_PROTO_IP4] = ip4_nodes };
  mihomo_main.rule_type = dpo_register_new_type (&vft, nodes);
}
