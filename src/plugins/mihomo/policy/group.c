/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo/mihomo.h>

int
mihomo_group_add_del (bool is_add, const u8 *name)
{
  mihomo_main_t *mm = &mihomo_main;
  mihomo_group_t *group;
  uword *id;

  id = hash_get_mem (mm->group_by_name, name);
  if (is_add && !id)
    {
      if (!mm->group_by_name)
	mm->group_by_name = hash_create_vec (0, sizeof (u8), sizeof (uword));
      pool_get_zero (mm->groups, group);
      group->selected = ~0;
      group->name = vec_dup (name);
      hash_set_mem (mm->group_by_name, group->name, group - mm->groups);
    }
  else if (!is_add && id)
    {
      group = pool_elt_at_index (mm->groups, *id);
      if (group->locks || vec_len (group->members))
	return VNET_API_ERROR_RSRC_IN_USE;
      vec_free (group->members);
      hash_unset_mem (mm->group_by_name, group->name);
      vec_free (group->name);
      pool_put (mm->groups, group);
    }
  return 0;
}

int
mihomo_group_member_add_del (bool is_add, const u8 *name, const u8 *outbound)
{
  mihomo_main_t *mm = &mihomo_main;
  uword *gid = hash_get_mem (mm->group_by_name, name);
  uword *oid = hash_get_mem (mm->outbound_by_name, outbound);
  if (!gid || !oid)
    return is_add ? VNET_API_ERROR_NO_SUCH_ENTRY : 0;

  mihomo_group_t *group = pool_elt_at_index (mm->groups, *gid);
  mihomo_outbound_t *ob = pool_elt_at_index (mm->outbounds, *oid);
  uword pos = vec_search (group->members, *oid);
  if (is_add && pos == ~0)
    {
      vec_add1 (group->members, *oid);
      ob->memberships++;
    }
  else if (!is_add && pos != ~0)
    {
      if (group->selected == *oid)
	{
	  if (group->locks)
	    return VNET_API_ERROR_RSRC_IN_USE;
	  dpo_reset (&group->next);
	  group->selected = ~0;
	}
      vec_del1 (group->members, pos);
      ob->memberships--;
    }
  return 0;
}

int
mihomo_group_select (const u8 *name, const u8 *outbound)
{
  mihomo_main_t *mm = &mihomo_main;
  uword *gid = hash_get_mem (mm->group_by_name, name);
  uword *oid = hash_get_mem (mm->outbound_by_name, outbound);
  if (!gid || !oid)
    return VNET_API_ERROR_NO_SUCH_ENTRY;

  mihomo_group_t *group = pool_elt_at_index (mm->groups, *gid);
  if (group->selected == *oid)
    return 0;
  if (vec_search (group->members, *oid) == ~0)
    return VNET_API_ERROR_NO_SUCH_ENTRY;

  mihomo_outbound_t *ob = pool_elt_at_index (mm->outbounds, *oid);
  dpo_stack (mm->group_type, DPO_PROTO_IP4, &group->next, &ob->dpo);
  group->selected = *oid;
  return 0;
}
