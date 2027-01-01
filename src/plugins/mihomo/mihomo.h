/* SPDX-License-Identifier: Apache-2.0 */

#ifndef included_mihomo_h
#define included_mihomo_h

#include <stdbool.h>
#include <vnet/vnet.h>
#include <vnet/fib/fib_table.h>
#include <vnet/dpo/load_balance.h>
#include <vlibapi/api_types.h>
#include <mihomo/mihomo.api_types.h>
#include <mihomo_dns/mihomo_dns.h>

/* Internal action outside the legacy API enum. */
#define MIHOMO_ACTION_SESSION 3

typedef struct
{
  dpo_id_t dpo;
  u8 action;
  u32 memberships;
  u8 *name;
} mihomo_outbound_t;

enum
{
  MIHOMO_SELECT = 1,
  MIHOMO_URL_TEST,
  MIHOMO_FALLBACK,
  MIHOMO_ROUND_ROBIN,
  MIHOMO_CONSISTENT_HASH,
  MIHOMO_GROUP_DEPTH = 8,
  MIHOMO_CHILD_LIMIT = 256,
};

typedef struct
{
  index_t index;
  bool is_group;
  bool active;
  u16 reserved;
} mihomo_child_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cache0);
  u32 position, stateless_position;
  u64 last_used_ms; /* Worker-owned, zero until first use. */
} mihomo_cursor_t;
STATIC_ASSERT_SIZEOF (mihomo_cursor_t, CLIB_CACHE_LINE_BYTES);

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cache0);
  dpo_id_t next;
  index_t selected;
  u32 locks;
  u8 *name;
  index_t *members;
  mihomo_child_t *children;
  index_t *eligible;
  mihomo_cursor_t *cursors;
  u8 mode;
} mihomo_group_t;
STATIC_ASSERT_SIZEOF (mihomo_group_t, CLIB_CACHE_LINE_BYTES);

typedef struct
{
  u32 table_id;
  ip4_address_t address;
  u32 len;
} mihomo_rule_key_t;

typedef struct
{
  dpo_id_t next;
  u32 locks;
  mihomo_rule_key_t key;
} mihomo_rule_t;

/* Align pool bases, not individual entries. Keep the forwarding DPO first. */
STATIC_ASSERT_OFFSET_OF (mihomo_rule_t, next, 0);
STATIC_ASSERT_OFFSET_OF (mihomo_group_t, next, 0);
STATIC_ASSERT_OFFSET_OF (mihomo_group_t, selected, sizeof (dpo_id_t));
STATIC_ASSERT_OFFSET_OF (mihomo_outbound_t, dpo, 0);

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
  index_t outbound;
  u32 sniff_slot;
} mihomo_flow_binding_t;
STATIC_ASSERT_SIZEOF (mihomo_flow_binding_t, 8);

typedef struct
{
  mihomo_fib_config_t *config_by_fib;
  u32 *tenant_generation;
  u32 generation;
  dpo_id_t sniff_dpo;
  /* Keep lifecycle refs unnamed and private to avoid stats segment resets.
     SFDP owners update their own row. Read totals under the worker barrier. */
  vlib_simple_counter_main_t flow_refs;
  vlib_combined_counter_main_t traffic;
  mihomo_group_t *groups;
  uword *group_by_name;
  mihomo_outbound_t *outbounds;
  uword *outbound_by_name;
  mihomo_rule_t *rules;
  uword *rule_by_key;
  u16 msg_id_base;
  fib_source_t source;
  dpo_type_t group_type;
  dpo_type_t rule_type;
  const mihomo_dns_vft_t *dns;
} mihomo_main_t;

extern mihomo_main_t mihomo_main;

/* DPO locks, memberships and session references pin indices, not addresses.
   Resolve again after any operation that may grow the corresponding pool. */
static_always_inline mihomo_group_t *
mihomo_group_get (index_t index)
{
  return pool_elt_at_index (mihomo_main.groups, index);
}

static_always_inline mihomo_rule_t *
mihomo_rule_get (index_t index)
{
  return pool_elt_at_index (mihomo_main.rules, index);
}

static_always_inline mihomo_outbound_t *
mihomo_outbound_get (index_t index)
{
  return pool_elt_at_index (mihomo_main.outbounds, index);
}

index_t mihomo_group_by_name (const u8 *name);
int mihomo_group_add_del (bool is_add, const u8 *name);
int mihomo_outbound_add_del (bool is_add, const u8 *name, u8 action);
int mihomo_group_member_add_del (bool is_add, const u8 *name, const u8 *outbound);
int mihomo_group_update (vl_api_mihomo_group_lb_update_t *mp);
int mihomo_group_select (const u8 *name, const u8 *outbound);
int mihomo_fib_rule_add_del (bool is_add, mihomo_rule_key_t key, const u8 *name);
#define MIHOMO_DOMAIN_RULE ((u32) ~0)
void mihomo_rule_create (mihomo_rule_key_t key, index_t group, dpo_id_t *dpo);

static_always_inline const dpo_id_t *
mihomo_rule_next (index_t id)
{
  return &mihomo_rule_get (id)->next;
}

int mihomo_session_get_dpo_by_name (dpo_id_t *parent, const u8 *name);
bool mihomo_session_mapped_udp (u32 outbound);
void mihomo_session_decided (u32 index, int result, ip4_address_t dst);
bool mihomo_sniff_enabled (u16 port, ip4_address_t dst, const char *name);
int mihomo_sniff_prepare (void);
int mihomo_sniff_decide (u32 index, const char *host, const char *destination, ip4_address_t *dst);
ip4_address_t mihomo_fakeip_udp_target (u32 index, ip4_address_t dst);
int mihomo_fakeip_flow_domain (u32 flow_index, char *name);
int mihomo_dialer_group_lock (const char *name, u32 *index);
const u8 *mihomo_dialer_group_name (u32 index);
void mihomo_dialer_group_unlock (u32 index);
int mihomo_dialer_group_pick (u32 index, ip4_address_t dst, bool traffic);
int mihomo_fakeip_route (bool add, u8 mapping_index, u32 table_id, ip4_address_t base, u8 len);
void mihomo_fakeip_slot_done (u32 thread, u32 slot, ip4_address_t address);
void mihomo_fakeip_slots_flush (u8 changed);
void mihomo_probe_dns_done (u32 thread, u32 slot, ip4_address_t address);
void mihomo_group_dpo_init (void);
void mihomo_rule_dpo_init (void);
void mihomo_flow_configure_fib (u32 fib_index, u32 table_id);

#endif
