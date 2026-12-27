/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo/policy/domain.h>
#include <mihomo/flow/connections.h>
#include <vlibapi/api.h>
#include <vlib/api/api.h>
#include <vnet/ip/ip_types_api.h>
#include <mihomo/mihomo.api_enum.h>

#define REPLY_MSG_ID_BASE mihomo_main.msg_id_base
#include <vlibapi/api_helper_macros.h>

static u8 *
decode_group (void *mp, u32 size, vl_api_string_t *field)
{
  u32 len = vl_msg_api_get_msg_length (mp);
  if (len <= size || vl_api_string_len (field) != len - size || memchr (field->buf, 0, len - size))
    return 0;
  return vl_api_from_api_to_new_vec (mp, field);
}

static bool
valid_outbound (const u8 *name, u32 size)
{
  const u8 *end = memchr (name, 0, size);
  if (!end || end == name)
    return false;
  for (const u8 *p = end + 1; p < name + size; p++)
    if (*p)
      return false;
  return true;
}

static void
vl_api_mihomo_group_add_del_t_handler (vl_api_mihomo_group_add_del_t *mp)
{
  vl_api_mihomo_group_add_del_reply_t *rmp;
  u8 *name = decode_group (mp, sizeof (*mp), &mp->name);
  int rv = name ? mihomo_group_add_del (mp->is_add, name) : VNET_API_ERROR_INVALID_VALUE;
  vec_free (name);
  REPLY_MACRO_END (VL_API_MIHOMO_GROUP_ADD_DEL_REPLY);
}

static void
vl_api_mihomo_group_dump_t_handler (vl_api_mihomo_group_dump_t *mp)
{
  vl_api_registration_t *rp = vl_api_client_index_to_registration (mp->client_index);
  vl_api_mihomo_group_details_t *rmp;
  mihomo_main_t *mm = &mihomo_main;
  mihomo_group_t *group;
  u32 context = mp->context;

  if (!rp)
    return;

  pool_foreach (group, mm->groups)
    {
      REPLY_MACRO_DETAILS5_END (VL_API_MIHOMO_GROUP_DETAILS, vec_len (group->name), rp, context, ({
				  rmp->group_id = group - mm->groups;
				  vl_api_vec_to_api_string (group->name, &rmp->name);
				}));
    }
}

static void
vl_api_mihomo_outbound_add_del_t_handler (vl_api_mihomo_outbound_add_del_t *mp)
{
  vl_api_mihomo_outbound_add_del_reply_t *rmp;
  int rv = VNET_API_ERROR_INVALID_VALUE;
  if (valid_outbound (mp->name, sizeof (mp->name)))
    {
      if (mp->is_add && mp->action != MIHOMO_ACTION_DIRECT && mp->action != MIHOMO_ACTION_REJECT)
	rv = VNET_API_ERROR_UNSUPPORTED;
      else
	rv = mihomo_outbound_add_del (mp->is_add, mp->name, mp->is_add ? mp->action : 0);
    }
  REPLY_MACRO_END (VL_API_MIHOMO_OUTBOUND_ADD_DEL_REPLY);
}

static void
vl_api_mihomo_outbound_dump_t_handler (vl_api_mihomo_outbound_dump_t *mp)
{
  vl_api_registration_t *rp = vl_api_client_index_to_registration (mp->client_index);
  vl_api_mihomo_outbound_details_t *rmp;
  mihomo_main_t *mm = &mihomo_main;
  mihomo_outbound_t *ob;
  u32 context = mp->context;
  if (!rp)
    return;
  pool_foreach (ob, mm->outbounds)
    {
      if (ob->action == MIHOMO_ACTION_SESSION)
	continue;
      REPLY_MACRO_DETAILS4_END (VL_API_MIHOMO_OUTBOUND_DETAILS, rp, context, ({
				  rmp->outbound_id = ob - mm->outbounds;
				  rmp->action = ob->action;
				  strncpy ((char *) rmp->name, (char *) ob->name,
					   sizeof (rmp->name));
				}));
    }
}

static void
vl_api_mihomo_session_outbound_add_del_t_handler (vl_api_mihomo_session_outbound_add_del_t *mp)
{
  vl_api_mihomo_session_outbound_add_del_reply_t *rmp;
  int rv = VNET_API_ERROR_INVALID_VALUE;
  if (valid_outbound (mp->name, sizeof (mp->name)))
    rv = mihomo_outbound_add_del (mp->is_add, mp->name, MIHOMO_ACTION_SESSION);
  REPLY_MACRO_END (VL_API_MIHOMO_SESSION_OUTBOUND_ADD_DEL_REPLY);
}

static void
vl_api_mihomo_session_outbound_dump_t_handler (vl_api_mihomo_session_outbound_dump_t *mp)
{
  vl_api_registration_t *rp = vl_api_client_index_to_registration (mp->client_index);
  vl_api_mihomo_session_outbound_details_t *rmp;
  mihomo_main_t *mm = &mihomo_main;
  mihomo_outbound_t *ob;
  u32 context = mp->context;
  if (!rp)
    return;
  pool_foreach (ob, mm->outbounds)
    {
      if (ob->action != MIHOMO_ACTION_SESSION)
	continue;
      REPLY_MACRO_DETAILS4_END (VL_API_MIHOMO_SESSION_OUTBOUND_DETAILS, rp, context, ({
				  rmp->outbound_id = ob - mm->outbounds;
				  strncpy ((char *) rmp->name, (char *) ob->name,
					   sizeof (rmp->name));
				}));
    }
}

static void
vl_api_mihomo_group_member_add_del_t_handler (vl_api_mihomo_group_member_add_del_t *mp)
{
  vl_api_mihomo_group_member_add_del_reply_t *rmp;
  u8 *name = decode_group (mp, sizeof (*mp), &mp->group);
  int rv = VNET_API_ERROR_INVALID_VALUE;
  if (name && valid_outbound (mp->outbound, sizeof (mp->outbound)))
    rv = mihomo_group_member_add_del (mp->is_add, name, mp->outbound);
  vec_free (name);
  REPLY_MACRO_END (VL_API_MIHOMO_GROUP_MEMBER_ADD_DEL_REPLY);
}

static void
vl_api_mihomo_group_select_t_handler (vl_api_mihomo_group_select_t *mp)
{
  vl_api_mihomo_group_select_reply_t *rmp;
  u8 *name = decode_group (mp, sizeof (*mp), &mp->group);
  int rv = VNET_API_ERROR_INVALID_VALUE;
  if (name && valid_outbound (mp->outbound, sizeof (mp->outbound)))
    rv = mihomo_group_select (name, mp->outbound);
  vec_free (name);
  REPLY_MACRO_END (VL_API_MIHOMO_GROUP_SELECT_REPLY);
}

static void
vl_api_mihomo_group_member_dump_t_handler (vl_api_mihomo_group_member_dump_t *mp)
{
  vl_api_registration_t *rp = vl_api_client_index_to_registration (mp->client_index);
  vl_api_mihomo_group_member_details_t *rmp;
  mihomo_main_t *mm = &mihomo_main;
  mihomo_group_t *group;
  u32 context = mp->context;
  if (!rp)
    return;
  pool_foreach (group, mm->groups)
    {
      index_t *id;
      vec_foreach (id, group->members)
	{
	  mihomo_outbound_t *ob = mihomo_outbound_get (*id);
	  REPLY_MACRO_DETAILS5_END (
	    VL_API_MIHOMO_GROUP_MEMBER_DETAILS, vec_len (group->name), rp, context, ({
	      rmp->selected = group->selected == *id;
	      strncpy ((char *) rmp->outbound, (char *) ob->name, sizeof (rmp->outbound));
	      vl_api_vec_to_api_string (group->name, &rmp->group);
	    }));
	}
    }
}

static void
vl_api_mihomo_group_lb_update_t_handler (vl_api_mihomo_group_lb_update_t *mp)
{
  vl_api_mihomo_group_lb_update_reply_t *rmp;
  int rv = VNET_API_ERROR_INVALID_VALUE;
  if (mp->count > MIHOMO_CHILD_LIMIT ||
      vl_msg_api_get_msg_length (mp) != sizeof (*mp) + mp->count * sizeof (*mp->members) ||
      !valid_outbound (mp->group, sizeof (mp->group)))
    goto done;
  for (u32 i = 0; i < mp->count; i++)
    if (!valid_outbound (mp->members[i].name, sizeof (mp->members[i].name)))
      goto done;
  rv = mihomo_group_update (mp);
done:
  REPLY_MACRO_END (VL_API_MIHOMO_GROUP_LB_UPDATE_REPLY);
}

static void
vl_api_mihomo_group_lb_dump_t_handler (vl_api_mihomo_group_lb_dump_t *mp)
{
  vl_api_registration_t *rp = vl_api_client_index_to_registration (mp->client_index);
  vl_api_mihomo_group_lb_details_t *rmp;
  mihomo_group_t *g;
  u32 context = mp->context;
  if (!rp)
    return;
  pool_foreach (g, mihomo_main.groups)
    {
      if (!g->mode)
	continue;
      u32 bytes = vec_len (g->children) * sizeof (*rmp->members);
      REPLY_MACRO_DETAILS5_END (VL_API_MIHOMO_GROUP_LB_DETAILS, bytes, rp, context, ({
				  clib_memset (rmp->group, 0, sizeof (rmp->group));
				  clib_memcpy_fast (rmp->group, g->name, vec_len (g->name));
				  rmp->mode = g->mode;
				  rmp->selected = g->selected;
				  rmp->count = vec_len (g->children);
				  for (u32 i = 0; i < rmp->count; i++)
				    {
				      mihomo_child_t *c = g->children + i;
				      vl_api_mihomo_group_child_t *m = rmp->members + i;
				      u8 *name = c->is_group ? mihomo_group_get (c->index)->name :
							       mihomo_outbound_get (c->index)->name;
				      clib_memset (m->name, 0, sizeof (m->name));
				      clib_memcpy_fast (m->name, name, vec_len (name));
				      m->is_group = c->is_group;
				      m->active = c->active;
				    }
				}));
    }
}

static void
vl_api_mihomo_fib_rule_add_del_t_handler (vl_api_mihomo_fib_rule_add_del_t *mp)
{
  vl_api_mihomo_fib_rule_add_del_reply_t *rmp;
  mihomo_rule_key_t key = { .table_id = mp->table_id, .len = mp->prefix.len };
  ip4_address_decode (mp->prefix.address, &key.address);
  u8 *name = decode_group (mp, sizeof (*mp), &mp->group);
  int rv = VNET_API_ERROR_INVALID_VALUE;
  if (mihomo_ruleset_active (key.table_id))
    rv = VNET_API_ERROR_RSRC_IN_USE;
  else if ((!mp->is_add || name) && key.len <= 32)
    {
      key.address.as_u32 &= ip4_main.fib_masks[key.len];
      u64 before = hash_get_mem (mihomo_main.rule_by_key, &key) ? RULESET_FIB_BYTES : 0;
      u64 after = mp->is_add ? RULESET_FIB_BYTES : 0;
      rv = ruleset_check_budget (before, after, 0);
      if (!rv)
	rv = mihomo_fib_rule_add_del (mp->is_add, key, name);
      if (!rv)
	ruleset_account_change (before, after);
    }
  vec_free (name);
  REPLY_MACRO_END (VL_API_MIHOMO_FIB_RULE_ADD_DEL_REPLY);
}

static void
vl_api_mihomo_rule_dump_t_handler (vl_api_mihomo_rule_dump_t *mp)
{
  vl_api_registration_t *rp = vl_api_client_index_to_registration (mp->client_index);
  vl_api_mihomo_rule_details_t *rmp;
  mihomo_main_t *mm = &mihomo_main;
  hash_pair_t *pair;
  u32 context = mp->context;
  if (!rp)
    return;
  /* Only report configured rules, even if another DPO still holds a retired rule. */
  hash_foreach_pair (pair, mm->rule_by_key, ({
		       mihomo_rule_t *rule = mihomo_rule_get (pair->value[0]);
		       if (!mihomo_ruleset_active (rule->key.table_id))
			 {
			   mihomo_group_t *group = mihomo_group_get (rule->next.dpoi_index);
			   REPLY_MACRO_DETAILS5_END (
			     VL_API_MIHOMO_RULE_DETAILS, vec_len (group->name), rp, context, ({
			       rmp->table_id = rule->key.table_id;
			       rmp->prefix.len = rule->key.len;
			       ip4_address_encode (&rule->key.address, rmp->prefix.address);
			       vl_api_vec_to_api_string (group->name, &rmp->group);
			     }));
			 }
		     }));
}

static void
vl_api_mihomo_domain_table_replace_t_handler (vl_api_mihomo_domain_table_replace_t *mp)
{
  vl_api_mihomo_domain_table_replace_reply_t *rmp;
  int rv = VNET_API_ERROR_INVALID_VALUE;
  if (mp->count <= DOMAIN_LIMIT &&
      vl_msg_api_get_msg_length (mp) == sizeof (*mp) + mp->count * sizeof (*mp->entries))
    rv = domain_table_replace (mp->domain_table_id, mp->entries, mp->count);
  REPLY_MACRO_END (VL_API_MIHOMO_DOMAIN_TABLE_REPLACE_REPLY);
}

static void
vl_api_mihomo_domain_table_dump_t_handler (vl_api_mihomo_domain_table_dump_t *mp)
{
  vl_api_registration_t *rp = vl_api_client_index_to_registration (mp->client_index);
  vl_api_mihomo_domain_table_details_t *rmp;
  domain_table_t *item;
  u32 context = mp->context;
  if (!rp)
    return;
  vec_foreach (item, domain_tables)
    {
      if (!item->groups || item->managed)
	continue;
      u32 bytes = vec_len (item->groups) * sizeof (domain_key_t);
      REPLY_MACRO_DETAILS5_END (VL_API_MIHOMO_DOMAIN_TABLE_DETAILS, bytes, rp, context, ({
				  rmp->domain_table_id = item->id;
				  rmp->count = vec_len (item->groups);
				  for (u32 i = 0; i < rmp->count; i++)
				    domain_encode_key (item, i, rmp->entries + i);
				}));
    }
}

static void
vl_api_mihomo_domain_policy_replace_t_handler (vl_api_mihomo_domain_policy_replace_t *mp)
{
  vl_api_mihomo_domain_policy_replace_reply_t *rmp;
  int rv = VNET_API_ERROR_INVALID_VALUE;
  if (mp->count <= DOMAIN_LIMIT &&
      vl_msg_api_get_msg_length (mp) == sizeof (*mp) + mp->count * sizeof (*mp->entries))
    rv = domain_policy_replace (mp->table_id, mp->domain_table_id, mp->entries, mp->count);
  REPLY_MACRO_END (VL_API_MIHOMO_DOMAIN_POLICY_REPLACE_REPLY);
}

static void
vl_api_mihomo_domain_policy_dump_t_handler (vl_api_mihomo_domain_policy_dump_t *mp)
{
  vl_api_registration_t *rp = vl_api_client_index_to_registration (mp->client_index);
  vl_api_mihomo_domain_policy_details_t *rmp;
  domain_policy_t *item;
  u32 context = mp->context;
  if (!rp)
    return;
  pool_foreach (item, domain_policies)
    {
      if (domain_tables[item->table_index].managed)
	continue;
      u32 bytes = vec_len (item->entries) * sizeof (domain_entry_t);
      REPLY_MACRO_DETAILS5_END (VL_API_MIHOMO_DOMAIN_POLICY_DETAILS, bytes, rp, context, ({
				  rmp->table_id = item->id;
				  rmp->domain_table_id = domain_tables[item->table_index].id;
				  rmp->count = vec_len (item->entries);
				  for (u32 i = 0; i < rmp->count; i++)
				    domain_encode_entry (item->entries + i, rmp->entries + i);
				}));
    }
}

static void
vl_api_mihomo_ruleset_get_t_handler (vl_api_mihomo_ruleset_get_t *mp)
{
  vl_api_mihomo_ruleset_get_reply_t *rmp;
  u32 bytes = clib_min (mp->limit, RULESET_PAGE) * sizeof (*rmp->entries);
  int rv = 0;
  REPLY_MACRO3_ZERO_END (VL_API_MIHOMO_RULESET_GET_REPLY, bytes,
			 ({ rmp->retval = ruleset_get (mp, rmp); }));
}

static void
vl_api_mihomo_ruleset_begin_t_handler (vl_api_mihomo_ruleset_begin_t *mp)
{
  vl_api_mihomo_ruleset_begin_reply_t *rmp;
  u64 handle = 0;
  int rv = ruleset_begin (mp, &handle);
  REPLY_MACRO2_END (VL_API_MIHOMO_RULESET_BEGIN_REPLY, ({ rmp->handle = handle; }));
}

static void
vl_api_mihomo_ruleset_append_t_handler (vl_api_mihomo_ruleset_append_t *mp)
{
  vl_api_mihomo_ruleset_append_reply_t *rmp;
  int rv = ruleset_append (mp);
  REPLY_MACRO_END (VL_API_MIHOMO_RULESET_APPEND_REPLY);
}

static void
vl_api_mihomo_ruleset_commit_t_handler (vl_api_mihomo_ruleset_commit_t *mp)
{
  vl_api_mihomo_ruleset_commit_reply_t *rmp;
  int rv = ruleset_finish (mp->client_index, mp->handle, true);
  REPLY_MACRO_END (VL_API_MIHOMO_RULESET_COMMIT_REPLY);
}

static void
vl_api_mihomo_ruleset_abort_t_handler (vl_api_mihomo_ruleset_abort_t *mp)
{
  vl_api_mihomo_ruleset_abort_reply_t *rmp;
  int rv = ruleset_finish (mp->client_index, mp->handle, false);
  REPLY_MACRO_END (VL_API_MIHOMO_RULESET_ABORT_REPLY);
}

static void
vl_api_mihomo_connections_get_t_handler (vl_api_mihomo_connections_get_t *mp)
{
  mihomo_connections_get (mp);
}

static void
vl_api_mihomo_connections_close_t_handler (vl_api_mihomo_connections_close_t *mp)
{
  mihomo_connections_close (mp);
}

#include <mihomo/mihomo.api.c>

static clib_error_t *
mihomo_api_init (vlib_main_t *vm)
{
  mihomo_main.msg_id_base = setup_message_id_table ();
  /* Main owns configuration. Table and group replacements synchronize
     only while publishing, and connection requests run on SFDP owners. */
  const u16 messages[] = {
    VL_API_MIHOMO_GROUP_DUMP,
    VL_API_MIHOMO_OUTBOUND_DUMP,
    VL_API_MIHOMO_SESSION_OUTBOUND_DUMP,
    VL_API_MIHOMO_GROUP_MEMBER_DUMP,
    VL_API_MIHOMO_GROUP_LB_DUMP,
    VL_API_MIHOMO_RULE_DUMP,
    VL_API_MIHOMO_DOMAIN_TABLE_DUMP,
    VL_API_MIHOMO_DOMAIN_POLICY_DUMP,
    VL_API_MIHOMO_DOMAIN_TABLE_REPLACE,
    VL_API_MIHOMO_GROUP_SELECT,
    VL_API_MIHOMO_GROUP_LB_UPDATE,
    VL_API_MIHOMO_RULESET_GET,
    VL_API_MIHOMO_RULESET_BEGIN,
    VL_API_MIHOMO_RULESET_APPEND,
    VL_API_MIHOMO_RULESET_COMMIT,
    VL_API_MIHOMO_RULESET_ABORT,
    VL_API_MIHOMO_CONNECTIONS_GET,
    VL_API_MIHOMO_CONNECTIONS_CLOSE,
  };
  for (u32 i = 0; i < ARRAY_LEN (messages); i++)
    vl_api_set_msg_thread_safe (vlibapi_get_main (), mihomo_main.msg_id_base + messages[i], 1);
  return 0;
}

VLIB_API_INIT_FUNCTION (mihomo_api_init);
