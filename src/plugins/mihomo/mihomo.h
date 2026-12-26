/* SPDX-License-Identifier: Apache-2.0 */

#ifndef included_mihomo_h
#define included_mihomo_h

#include <stdbool.h>
#include <vnet/vnet.h>
#include <vnet/fib/fib_table.h>
#include <vlibapi/api_types.h>
#include <mihomo/mihomo.api_types.h>

/* Internal action outside the legacy API enum. */
#define MIHOMO_ACTION_SESSION 3

typedef struct
{
  u8 *name;
  u8 action;
  u32 memberships;
  u32 flow_refs;
  dpo_id_t dpo;
} mihomo_outbound_t;

typedef struct
{
  u8 *name;
  u32 *members;
  u32 selected;
  u32 locks;
  dpo_id_t next;
} mihomo_group_t;

typedef struct
{
  u32 table_id;
  ip4_address_t address;
  u32 len;
} mihomo_rule_key_t;

typedef struct
{
  mihomo_rule_key_t key;
  u32 locks;
  dpo_id_t next;
} mihomo_rule_t;

typedef enum
{
  MIHOMO_STATELESS,
  MIHOMO_INVALID_CHAIN,
  MIHOMO_STATEFUL,
} mihomo_flow_mode_t;

typedef struct
{
  u32 context_id;
  u16 tenant_index;
  u16 mode;
} mihomo_fib_config_t;

typedef struct
{
  mihomo_fib_config_t *config_by_fib;
  /* Each SFDP session owner writes its own outbound slot. */
  index_t *outbound_by_session;
  mihomo_group_t *groups;
  uword *group_by_name;
  mihomo_outbound_t *outbounds;
  uword *outbound_by_name;
  mihomo_rule_t *rules;
  uword *rule_by_key;
  fib_source_t source;
  dpo_type_t group_type;
  dpo_type_t rule_type;
  int (*session_get_dpo) (dpo_id_t *parent, const u8 *name);
} mihomo_main_t;

extern mihomo_main_t mihomo_main;

int mihomo_group_add_del (bool is_add, const u8 *name);
int mihomo_outbound_add_del (bool is_add, const u8 *name, u8 action);
int mihomo_group_member_add_del (bool is_add, const u8 *name, const u8 *outbound);
int mihomo_group_select (const u8 *name, const u8 *outbound);
int mihomo_fib_rule_add_del (bool is_add, mihomo_rule_key_t key, const u8 *name);
void mihomo_group_dpo_init (void);
void mihomo_rule_dpo_init (void);
void mihomo_flow_configure_fib (u32 fib_index, u32 table_id);

#endif
