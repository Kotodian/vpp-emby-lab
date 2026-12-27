/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo/dpo/forward.h>
#include <vlib/unix/plugin.h>

static bool (*reserved) (u32 table, ip4_address_t address);
static char *rule_errors[] = { "Reserved Fake-IP destination" };

static void
mihomo_rule_lock (dpo_id_t *dpo)
{
  mihomo_rule_get (dpo->dpoi_index)->locks++;
}

static void
mihomo_rule_unlock (dpo_id_t *dpo)
{
  mihomo_rule_t *rule = mihomo_rule_get (dpo->dpoi_index);
  ASSERT (rule->locks > 0);
  if (--rule->locks == 0)
    {
      dpo_reset (&rule->next);
      pool_put (mihomo_main.rules, rule);
    }
}

static u8 *
format_mihomo_rule (u8 *s, va_list *args)
{
  index_t id = va_arg (*args, index_t);
  u32 indent = va_arg (*args, u32);
  mihomo_rule_t *rule = mihomo_rule_get (id);
  return format (s, "mihomo-rule[%u] %U", id, format_dpo_id, &rule->next, indent);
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
  index_t id = vnet_buffer (b)->ip.adj_index[VLIB_TX];
  clib_prefetch_load (mihomo_rule_get (id & ~MIHOMO_RULE_RESUME));
  if (!(id & MIHOMO_RULE_RESUME))
    clib_prefetch_load (vlib_buffer_get_current (b));
}

static_always_inline u16
last_stage (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b)
{
  index_t id = vnet_buffer (b)->ip.adj_index[VLIB_TX];
  bool resume = (id & MIHOMO_RULE_RESUME) != 0;
  id &= ~MIHOMO_RULE_RESUME;
  /* After aggregate withdrawal a cached answer can still hit MATCH.
     SFDP already validated the lease on the resume arc. */
  if (!resume && reserved)
    {
      ip4_header_t *ip = vlib_buffer_get_current (b);
      if (PREDICT_FALSE (reserved (mihomo_rule_get (id)->key.table_id, ip->dst_address)))
	{
	  b->error = node->errors[0];
	  return 0;
	}
    }
  const dpo_id_t *next = mihomo_rule_next (id);
  mihomo_trace (vm, node, b, id, next->dpoi_index);
  vnet_buffer (b)->ip.adj_index[VLIB_TX] = next->dpoi_index;
  return resume ? 1 : next->dpoi_next_node;
}

#include <vnet/pipeline.h>

VLIB_NODE_FN (mihomo_rule_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return dispatch_pipeline (vm, node, frame);
}

VLIB_REGISTER_NODE (mihomo_rule_node) = {
  .name = "mihomo-rule-ip4",
  .n_errors = ARRAY_LEN (rule_errors),
  .error_strings = rule_errors,
  .n_next_nodes = 2,
  .next_nodes = { "error-drop", "mihomo-fakeip-resume" },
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
  reserved = vlib_get_plugin_symbol ("mihomo_dns_plugin.so", "mihomo_fakeip_reserved");
  mihomo_main.rule_type = dpo_register_new_type (&vft, nodes);
}
