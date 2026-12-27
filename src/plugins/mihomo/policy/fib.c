/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo/flow/fakeip.h>
#include <vnet/ip/ip.h>

int
mihomo_fib_rule_add_del (bool is_add, mihomo_rule_key_t key, const u8 *name)
{
  mihomo_main_t *mm = &mihomo_main;
  if (!key.table_id || key.table_id == ~0 || key.len > 32)
    return VNET_API_ERROR_INVALID_VALUE;

  key.address.as_u32 &= ip4_main.fib_masks[key.len];
  uword *id = hash_get_mem (mm->rule_by_key, &key);
  if (!is_add && !id)
    return 0;

  u32 fib_index = fib_table_find (FIB_PROTOCOL_IP4, key.table_id);
  if (fib_index == ~0)
    return VNET_API_ERROR_NO_SUCH_FIB;

  if (is_add && mihomo_fakeip_conflict (fib_index, key.address, key.len))
    return VNET_API_ERROR_RSRC_IN_USE;

  fib_prefix_t prefix = {
    .fp_proto = FIB_PROTOCOL_IP4,
    .fp_len = key.len,
    .fp_addr.ip4 = key.address,
  };
  if (!is_add)
    {
      fib_node_index_t entry = fib_table_lookup_exact_match (fib_index, &prefix);
      hash_unset_mem_free (&mm->rule_by_key, &key);
      if (entry != FIB_NODE_INDEX_INVALID && fib_entry_is_sourced (entry, mm->source))
	fib_table_entry_special_remove (fib_index, &prefix, mm->source);
      fib_table_unlock (fib_index, FIB_PROTOCOL_IP4, mm->source);
      return 0;
    }

  uword *gid = hash_get_mem (mm->group_by_name, name);
  if (!gid)
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  mihomo_group_t *group = mihomo_group_get (*gid);
  if (group->selected == INDEX_INVALID)
    return VNET_API_ERROR_INVALID_VALUE;
  if (id && mihomo_rule_get (*id)->next.dpoi_index == *gid)
    return 0;

  mihomo_flow_configure_fib (fib_index, key.table_id);

  /* Publish a fully stacked replacement. The last FIB reference retires the old rule. */
  dpo_id_t rule_dpo = DPO_INVALID;
  mihomo_rule_create (key, *gid, &rule_dpo);
  if (id)
    *id = rule_dpo.dpoi_index;
  else
    {
      fib_table_lock (fib_index, FIB_PROTOCOL_IP4, mm->source);
      if (!mm->rule_by_key)
	mm->rule_by_key = hash_create_mem (0, sizeof (key), sizeof (uword));
      hash_set_mem_alloc (&mm->rule_by_key, &key, rule_dpo.dpoi_index);
    }
  fib_table_entry_special_dpo_update (fib_index, &prefix, mm->source, FIB_ENTRY_FLAG_EXCLUSIVE,
				      &rule_dpo);
  dpo_reset (&rule_dpo);
  return 0;
}

void
mihomo_rule_create (mihomo_rule_key_t key, index_t group, dpo_id_t *dpo)
{
  mihomo_main_t *mm = &mihomo_main;
  mihomo_rule_t *rule;
  dpo_id_t group_dpo = DPO_INVALID;
  pool_get_aligned_zero (mm->rules, rule, CLIB_CACHE_LINE_BYTES);
  rule->key = key;
  dpo_set (&group_dpo, mm->group_type, DPO_PROTO_IP4, group);
  dpo_stack (mm->rule_type, DPO_PROTO_IP4, &rule->next, &group_dpo);
  dpo_reset (&group_dpo);
  dpo_set (dpo, mm->rule_type, DPO_PROTO_IP4, rule - mm->rules);
}
