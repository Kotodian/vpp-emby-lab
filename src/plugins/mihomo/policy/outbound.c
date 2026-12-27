/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo/mihomo.h>
#include <vnet/dpo/drop_dpo.h>
#include <vnet/dpo/lookup_dpo.h>

int
mihomo_outbound_add_del (bool is_add, const u8 *name, u8 action)
{
  mihomo_main_t *mm = &mihomo_main;
  uword *id = hash_get_mem (mm->outbound_by_name, name);
  index_t index = id ? *id : INDEX_INVALID;
  mihomo_outbound_t *ob = index != INDEX_INVALID ? mihomo_outbound_get (index) : 0;

  if (ob && (ob->action == MIHOMO_ACTION_SESSION) != (action == MIHOMO_ACTION_SESSION))
    return VNET_API_ERROR_INVALID_VALUE;

  if (ob && is_add && ob->action == action)
    return 0;
  if (ob && (ob->memberships || vlib_get_simple_counter (&mm->flow_refs, index)))
    return VNET_API_ERROR_RSRC_IN_USE;

  if (!is_add)
    {
      if (!ob)
	return 0;
      hash_unset_mem (mm->outbound_by_name, ob->name);
      dpo_reset (&ob->dpo);
      vec_free (ob->name);
      pool_put (mm->outbounds, ob);
      return 0;
    }

  /* Stack once from the group node so a pinned outbound stays usable after deselection. */
  dpo_id_t parent = DPO_INVALID;
  if (action == MIHOMO_ACTION_DIRECT)
    lookup_dpo_add_or_lock_w_fib_index (fib_table_find (FIB_PROTOCOL_IP4, 0), DPO_PROTO_IP4,
					LOOKUP_UNICAST, LOOKUP_INPUT_DST_ADDR,
					LOOKUP_TABLE_FROM_CONFIG, &parent);
  else if (action == MIHOMO_ACTION_REJECT)
    dpo_copy (&parent, drop_dpo_get (DPO_PROTO_IP4));
  else if (action == MIHOMO_ACTION_SESSION && mm->session_get_dpo)
    {
      int rv = mm->session_get_dpo (&parent, name);
      if (rv)
	return rv;
    }
  else
    return VNET_API_ERROR_UNSUPPORTED;

  if (index == INDEX_INVALID)
    {
      if (!mm->outbound_by_name)
	mm->outbound_by_name = hash_create_string (0, sizeof (uword));
      pool_get_aligned_zero (mm->outbounds, ob, CLIB_CACHE_LINE_BYTES);
      index = ob - mm->outbounds;
      vlib_validate_simple_counter (&mm->flow_refs, index);
      ASSERT (vlib_get_simple_counter (&mm->flow_refs, index) == 0);
      ob->name = format (0, "%s%c", name, 0);
      hash_set_mem (mm->outbound_by_name, ob->name, index);
    }
  else
    ob = mihomo_outbound_get (index);

  ob->action = action;
  dpo_stack (mm->group_type, DPO_PROTO_IP4, &ob->dpo, &parent);
  dpo_reset (&parent);
  return 0;
}
