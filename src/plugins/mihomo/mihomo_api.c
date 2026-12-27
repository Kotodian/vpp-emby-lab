/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo/policy/domain.h>
#include <vlibapi/api.h>
#include <vlib/api/api.h>
#include <vnet/ip/ip_types_api.h>
#include <mihomo/mihomo.api_enum.h>

static u16 mihomo_msg_id_base;
#define REPLY_MSG_ID_BASE mihomo_msg_id_base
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
vl_api_mihomo_fib_rule_add_del_t_handler (vl_api_mihomo_fib_rule_add_del_t *mp)
{
  vl_api_mihomo_fib_rule_add_del_reply_t *rmp;
  mihomo_rule_key_t key = { .table_id = mp->table_id, .len = mp->prefix.len };
  ip4_address_decode (mp->prefix.address, &key.address);
  u8 *name = decode_group (mp, sizeof (*mp), &mp->group);
  int rv = VNET_API_ERROR_INVALID_VALUE;
  if (!mp->is_add || name)
    rv = mihomo_fib_rule_add_del (mp->is_add, key, name);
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
		       mihomo_group_t *group = mihomo_group_get (rule->next.dpoi_index);
		       REPLY_MACRO_DETAILS5_END (
			 VL_API_MIHOMO_RULE_DETAILS, vec_len (group->name), rp, context, ({
			   rmp->table_id = rule->key.table_id;
			   rmp->prefix.len = rule->key.len;
			   ip4_address_encode (&rule->key.address, rmp->prefix.address);
			   vl_api_vec_to_api_string (group->name, &rmp->group);
			 }));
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
      if (!item->keys)
	continue;
      u32 bytes = vec_bytes (item->keys);
      REPLY_MACRO_DETAILS5_END (VL_API_MIHOMO_DOMAIN_TABLE_DETAILS, bytes, rp, context, ({
				  rmp->domain_table_id = item->id;
				  rmp->count = vec_len (item->keys);
				  clib_memcpy_fast (rmp->entries, item->keys, bytes);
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
      u32 bytes = vec_bytes (item->entries);
      REPLY_MACRO_DETAILS5_END (VL_API_MIHOMO_DOMAIN_POLICY_DETAILS, bytes, rp, context, ({
				  rmp->table_id = item->id;
				  rmp->domain_table_id = domain_tables[item->table_index].id;
				  rmp->count = vec_len (item->entries);
				  clib_memcpy_fast (rmp->entries, item->entries, bytes);
				}));
    }
}

#include <mihomo/mihomo.api.c>

static clib_error_t *
mihomo_api_init (vlib_main_t *vm)
{
  mihomo_msg_id_base = setup_message_id_table ();
  /* Compile on the API main thread. Only publication needs the barrier. */
  vl_api_set_msg_thread_safe (vlibapi_get_main (),
			      mihomo_msg_id_base + VL_API_MIHOMO_DOMAIN_TABLE_REPLACE, 1);
  return 0;
}

VLIB_API_INIT_FUNCTION (mihomo_api_init);
