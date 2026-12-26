/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo/mihomo.h>
#include <vlibapi/api.h>
#include <vlib/api/api.h>
#include <mihomo/mihomo.api_enum.h>
#include <mihomo/mihomo.api_types.h>

static u16 mihomo_msg_id_base;
#define REPLY_MSG_ID_BASE mihomo_msg_id_base
#include <vlibapi/api_helper_macros.h>

static void
vl_api_mihomo_group_add_del_t_handler (vl_api_mihomo_group_add_del_t *mp)
{
  vl_api_mihomo_group_add_del_reply_t *rmp;
  int rv = VNET_API_ERROR_INVALID_VALUE;
  u32 len = vl_msg_api_get_msg_length (mp);

  if (len >= sizeof (*mp) && vl_api_string_len (&mp->name) == len - sizeof (*mp))
    {
      u8 *name = vl_api_from_api_to_new_vec (mp, &mp->name);
      rv = mihomo_group_add_del (mp->is_add, name);
      vec_free (name);
    }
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

#include <mihomo/mihomo.api.c>

static clib_error_t *
mihomo_api_init (vlib_main_t *vm)
{
  mihomo_msg_id_base = setup_message_id_table ();
  return 0;
}

VLIB_INIT_FUNCTION (mihomo_api_init);
