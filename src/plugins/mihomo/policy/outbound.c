/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo/mihomo.h>
#include <vlib/unix/plugin.h>
#include <vnet/dpo/drop_dpo.h>
#include <vnet/dpo/lookup_dpo.h>

int
mihomo_outbound_add_del (bool is_add, const u8 *name, u8 action)
{
  mihomo_main_t *mm = &mihomo_main;
  uword *id = hash_get_mem (mm->outbound_by_name, name);
  mihomo_outbound_t *ob = id ? pool_elt_at_index (mm->outbounds, *id) : 0;

  if (ob && (ob->action == MIHOMO_ACTION_SESSION) != (action == MIHOMO_ACTION_SESSION))
    return VNET_API_ERROR_INVALID_VALUE;

  if (!is_add)
    {
      if (!ob)
	return 0;
      if (ob->memberships || ob->flow_refs)
	return VNET_API_ERROR_RSRC_IN_USE;
      hash_unset_mem (mm->outbound_by_name, ob->name);
      dpo_reset (&ob->dpo);
      vec_free (ob->name);
      pool_put (mm->outbounds, ob);
      return 0;
    }

  if (ob && ob->action == action)
    return 0;
  if (ob && (ob->memberships || ob->flow_refs))
    return VNET_API_ERROR_RSRC_IN_USE;

  /* Stack once from the group node so a pinned outbound stays usable after deselection. */
  dpo_id_t parent = DPO_INVALID;
  if (action == MIHOMO_ACTION_DIRECT)
    lookup_dpo_add_or_lock_w_fib_index (fib_table_find (FIB_PROTOCOL_IP4, 0), DPO_PROTO_IP4,
					LOOKUP_UNICAST, LOOKUP_INPUT_DST_ADDR,
					LOOKUP_TABLE_FROM_CONFIG, &parent);
  else if (action == MIHOMO_ACTION_REJECT)
    dpo_copy (&parent, drop_dpo_get (DPO_PROTO_IP4));
  else if (action == MIHOMO_ACTION_SESSION)
    {
      int (*get_dpo) (dpo_id_t *) =
	vlib_get_plugin_symbol ("mihomo_session_plugin.so", "mihomo_session_get_dpo");
      if (!get_dpo)
	return VNET_API_ERROR_UNSUPPORTED;
      int rv = get_dpo (&parent);
      if (rv)
	return rv;
    }
  else
    return VNET_API_ERROR_UNSUPPORTED;

  if (!ob)
    {
      if (!mm->outbound_by_name)
	mm->outbound_by_name = hash_create_string (0, sizeof (uword));
      pool_get_zero (mm->outbounds, ob);
      ob->name = format (0, "%s%c", name, 0);
      hash_set_mem (mm->outbound_by_name, ob->name, ob - mm->outbounds);
    }

  ob->action = action;
  dpo_stack (mm->group_type, DPO_PROTO_IP4, &ob->dpo, &parent);
  dpo_reset (&parent);
  return 0;
}
