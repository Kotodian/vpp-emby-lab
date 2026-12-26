/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo/mihomo.h>

int
mihomo_group_add_del (bool is_add, const u8 *name)
{
  mihomo_main_t *mm = &mihomo_main;
  mihomo_group_t *group;
  uword *id;

  if (!vec_len (name) || memchr (name, 0, vec_len (name)))
    return VNET_API_ERROR_INVALID_VALUE;

  id = hash_get_mem (mm->group_by_name, name);
  if (is_add && !id)
    {
      if (!mm->group_by_name)
	mm->group_by_name = hash_create_vec (0, sizeof (u8), sizeof (uword));
      pool_get (mm->groups, group);
      group->name = vec_dup (name);
      hash_set_mem (mm->group_by_name, group->name, group - mm->groups);
    }
  else if (!is_add && id)
    {
      group = pool_elt_at_index (mm->groups, *id);
      hash_unset_mem (mm->group_by_name, group->name);
      vec_free (group->name);
      pool_put (mm->groups, group);
    }
  return 0;
}
