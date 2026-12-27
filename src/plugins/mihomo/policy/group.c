/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo/mihomo.h>
#include <vppinfra/xxhash.h>
#include <vppinfra/crc32.h>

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
      pool_get_aligned_zero (mm->groups, group, CLIB_CACHE_LINE_BYTES);
      group->selected = INDEX_INVALID;
      group->next = (dpo_id_t) DPO_INVALID;
      group->name = vec_dup (name);
      hash_set_mem (mm->group_by_name, group->name, group - mm->groups);
    }
  else if (!is_add && id)
    {
      group = mihomo_group_get (*id);
      if (group->locks || vec_len (group->members) || group->mode)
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

  mihomo_group_t *group = mihomo_group_get (*gid);
  if (group->mode)
    return VNET_API_ERROR_RSRC_IN_USE;
  mihomo_outbound_t *ob = mihomo_outbound_get (*oid);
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
	  group->selected = INDEX_INVALID;
	}
      vec_del1 (group->members, pos);
      ASSERT (ob->memberships > 0);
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

  mihomo_group_t *group = mihomo_group_get (*gid);
  if (group->mode)
    return VNET_API_ERROR_RSRC_IN_USE;
  if (group->selected == *oid)
    return 0;
  if (vec_search (group->members, *oid) == ~0)
    return VNET_API_ERROR_NO_SUCH_ENTRY;

  mihomo_outbound_t *ob = mihomo_outbound_get (*oid);
  dpo_copy (&group->next, &ob->dpo);
  group->selected = *oid;
  return 0;
}

/* Validate all ancestors, including inactive edges. A child replacement can
   otherwise silently deepen a parent beyond the bounded data-plane walk. */
static u32
depth (index_t id, u8 *memo, u32 level)
{
  if (level > MIHOMO_GROUP_DEPTH)
    return level;
  if (memo[id])
    return memo[id];
  memo[id] = MIHOMO_GROUP_DEPTH + 1;
  u32 height = 1;
  mihomo_child_t *child;
  vec_foreach (child, mihomo_group_get (id)->children)
    if (child->is_group)
      {
	u32 below = depth (child->index, memo, level + 1);
	if (below >= MIHOMO_GROUP_DEPTH)
	  return MIHOMO_GROUP_DEPTH + 1;
	height = clib_max (height, below + 1);
      }
  return memo[id] = height;
}

static void
child_refs (mihomo_child_t *children, int delta)
{
  mihomo_child_t *child;
  vec_foreach (child, children)
    if (child->is_group)
      mihomo_group_get (child->index)->locks += delta;
    else
      mihomo_outbound_get (child->index)->memberships += delta;
}

static void
child_dpo (mihomo_child_t *child, dpo_id_t *dpo)
{
  if (child->is_group)
    dpo_set (dpo, mihomo_main.group_type, DPO_PROTO_IP4, child->index);
  else
    dpo_copy (dpo, &mihomo_outbound_get (child->index)->dpo);
}

/* Rendezvous scores depend only on bucket and child identity. Removing
   one child leaves every bucket won by a surviving child untouched. */
static void
consistent_buckets (mihomo_group_t *g)
{
  u64 seeds[MIHOMO_CHILD_LIMIT];
  u32 count = vec_len (g->eligible);
  for (u32 i = 0; i < count; i++)
    {
      mihomo_child_t child = g->children[g->eligible[i]];
      u8 *name = child.is_group ? mihomo_group_get (child.index)->name :
				  mihomo_outbound_get (child.index)->name;
      u32 len = vec_len (name) - !child.is_group;
      seeds[i] = ((u64) clib_crc32c (name, len) << 32) | ((u64) child.is_group << 16);
    }
  index_t *buckets = 0;
  vec_validate (buckets, 1023);
  for (u32 b = 0; b < vec_len (buckets); b++)
    {
      u64 best = 0;
      u32 winner = 0;
      for (u32 i = 0; i < count; i++)
	{
	  u64 score = clib_xxhash (seeds[i] | b);
	  if (score > best)
	    {
	      best = score;
	      winner = i;
	    }
	}
      buckets[b] = g->eligible[winner];
    }
  vec_free (g->eligible);
  g->eligible = buckets;
}

static void
stack_children (mihomo_group_t *g)
{
  if (g->mode < MIHOMO_ROUND_ROBIN)
    {
      child_dpo (&g->children[g->selected], &g->next);
      return;
    }
  for (u32 i = 0; i < vec_len (g->children); i++)
    if (g->children[i].active)
      vec_add1 (g->eligible, i);
  if (!g->eligible)
    vec_add1 (g->eligible, 0);
  if (g->mode == MIHOMO_ROUND_ROBIN)
    vec_validate_aligned (g->cursors, vlib_get_n_threads () - 1, CLIB_CACHE_LINE_BYTES);
  if (g->mode == MIHOMO_CONSISTENT_HASH && vec_len (g->eligible) > 1)
    consistent_buckets (g);
  u32 count = vec_len (g->eligible);
  u32 buckets = max_pow2 (count);
  index_t lb = load_balance_create (buckets, DPO_PROTO_IP4, IP_FLOW_HASH_DST_ADDR);
  dpo_set (&g->next, DPO_LOAD_BALANCE, DPO_PROTO_IP4, lb);
  for (u32 i = 0; i < buckets; i++)
    {
      dpo_id_t child = DPO_INVALID;
      child_dpo (&g->children[g->eligible[i % count]], &child);
      load_balance_set_bucket (lb, i, &child);
      dpo_reset (&child);
    }
}

static index_t
named_group (const u8 *s)
{
  u8 *key = 0;
  vec_add (key, s, strlen ((const char *) s));
  uword *match = hash_get_mem (mihomo_main.group_by_name, key);
  vec_free (key);
  return match ? *match : INDEX_INVALID;
}

int
mihomo_group_update (vl_api_mihomo_group_lb_update_t *mp)
{
  index_t id = named_group (mp->group);
  if (id == INDEX_INVALID)
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  mihomo_group_t *g = mihomo_group_get (id);
  if (g->members && vec_len (g->members))
    return VNET_API_ERROR_RSRC_IN_USE;
  if (!mp->count && g->locks)
    return VNET_API_ERROR_RSRC_IN_USE;
  if (mp->count && (!mp->mode || mp->mode > MIHOMO_CONSISTENT_HASH || mp->selected >= mp->count ||
		    (mp->mode >= MIHOMO_ROUND_ROBIN && mp->selected)))
    return VNET_API_ERROR_INVALID_VALUE;
  mihomo_child_t *children = 0;
  for (u32 i = 0; i < mp->count; i++)
    {
      vl_api_mihomo_group_child_t *m = mp->members + i;
      mihomo_child_t child = { .is_group = m->is_group, .active = m->active };
      if (m->is_group)
	{
	  child.index = named_group (m->name);
	  if (child.index == INDEX_INVALID ||
	      mihomo_group_get (child.index)->selected == INDEX_INVALID)
	    goto missing;
	}
      else
	{
	  uword *ob = hash_get_mem (mihomo_main.outbound_by_name, m->name);
	  if (!ob)
	    goto missing;
	  child.index = *ob;
	}
      vec_add1 (children, child);
    }
  if (mp->mode == g->mode && mp->selected == g->selected && mp->count == vec_len (g->children) &&
      mp->count && !memcmp (g->children, children, vec_bytes (children)))
    {
      vec_free (children);
      return 0;
    }
  mihomo_child_t *old = g->children;
  g->children = children;
  if (mp->count)
    {
      u8 *memo = 0;
      vec_validate (memo, vec_len (mihomo_main.groups) - 1);
      mihomo_group_t *parent;
      pool_foreach (parent, mihomo_main.groups)
	if (depth (parent - mihomo_main.groups, memo, 1) > MIHOMO_GROUP_DEPTH)
	  {
	    vec_free (memo);
	    g->children = old;
	    vec_free (children);
	    return VNET_API_ERROR_INVALID_VALUE;
	  }
      vec_free (memo);
    }
  child_refs (children, 1);
  child_refs (old, -1);
  vec_free (old);
  vec_free (g->eligible);
  vec_free (g->cursors);
  dpo_reset (&g->next);
  g->mode = mp->count ? mp->mode : 0;
  g->selected = mp->count ? mp->selected : INDEX_INVALID;
  if (mp->count)
    stack_children (g);
  return 0;
missing:
  vec_free (children);
  return VNET_API_ERROR_NO_SUCH_ENTRY;
}
