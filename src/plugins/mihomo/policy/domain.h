/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <mihomo/mihomo.h>
#include <vnet/tcp/tcp_packet.h>
#include <vppinfra/bihash_8_8.h>

#define DOMAIN_LIMIT 2048
enum
{
  DOMAIN_EXACT = 1,
  DOMAIN_SUFFIX,
  DOMAIN_KEYWORD,
  DOMAIN_REGEX,
  DOMAIN_IP,
  DOMAIN_NO_RESOLVE,
  DOMAIN_MATCH
};

typedef vl_api_mihomo_domain_key_t domain_key_t;
typedef vl_api_mihomo_domain_entry_t domain_entry_t;

typedef struct
{
  dpo_id_t rule;
  index_t list, sibling;
} domain_target_t;
STATIC_ASSERT_SIZEOF (domain_target_t, 16);

/* The main thread owns references. Published databases are immutable
   and each VPP thread serially uses its own block-scan scratch. */
typedef struct
{
  void *database;
  void **scratch;
  u32 refs;
} domain_program_t;

/* IDs are local to an immutable domain table. A policy maps each ID to
   its earliest terminal rule, independently of scan or hash order. */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cache0);
  domain_key_t *keys;
  u32 *collision;
  u64 suffix_lengths[4];
  u32 id, users;
  bool exact;
  CLIB_CACHE_LINE_ALIGN_MARK (cache1);
  clib_bihash_8_8_t *names;
  domain_program_t *program;
  u32 *pattern_ids;
  fib_node_t node;
  index_t *paths;
  domain_target_t *targets;
  u32 *canonical;
} domain_table_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cache0);
  u32 *rank;
  dpo_id_t *rules;
  u32 table_index, first_ip, fallback, first_domain;
  u32 fib;
  u32 id, generation;
  domain_entry_t *entries;
  CLIB_CACHE_LINE_ALIGN_MARK (cache1);
  uword *ip_ranks;
} domain_policy_t;

STATIC_ASSERT_OFFSET_OF (domain_table_t, names, CLIB_CACHE_LINE_BYTES);
STATIC_ASSERT_OFFSET_OF (domain_policy_t, ip_ranks, CLIB_CACHE_LINE_BYTES);
STATIC_ASSERT_OFFSET_OF (domain_policy_t, rank, 0);

extern domain_table_t *domain_tables;
extern domain_policy_t *domain_policies;
extern u32 *domain_by_fib;

static_always_inline domain_policy_t *
domain_policy_get (u32 fib)
{
  if (fib >= vec_len (domain_by_fib) || !domain_by_fib[fib])
    return 0;
  return pool_elt_at_index (domain_policies, domain_by_fib[fib] - 1);
}

static_always_inline u64
domain_hash (u8 kind, const u8 *s, u32 len)
{
  return ((u64) kind << 32) | clib_crc32c ((u8 *) s, len);
}

static_always_inline u32
domain_find (domain_table_t *t, u8 kind, const u8 *s, u32 len)
{
  clib_bihash_kv_8_8_t kv = { .key = domain_hash (kind, s, len) };
  if (!clib_bihash_search_inline_8_8 (t->names, &kv))
    for (u32 i = kv.value; i != ~0; i = t->collision[i])
      if (!t->keys[i].pattern[len] && !memcmp (t->keys[i].pattern, s, len))
	return i;
  return ~0;
}

extern u32 (*domain_suffix_selected) (domain_table_t *, const u32 *, const u8 *, u32, u32);
int domain_table_replace (u32 id, domain_key_t *keys, u32 count);
int domain_policy_replace (u32 id, u32 table_id, domain_entry_t *entries, u32 count);
u32 domain_lookup (domain_policy_t *p, const char *name);
u32 domain_ip_rank (domain_policy_t *p, ip4_address_t address, bool resumed);
static_always_inline index_t
domain_rule (domain_policy_t *p, u32 rank)
{
  if (rank >= vec_len (p->entries))
    return INDEX_INVALID;
  domain_entry_t *entry = p->entries + rank;
  dpo_id_t *dpo = p->rules + rank;
  if (entry->kind <= DOMAIN_REGEX)
    {
      domain_table_t *t = pool_elt_at_index (domain_tables, p->table_index);
      dpo = &t->targets[t->paths[entry->domain_index]].rule;
    }
  return dpo->dpoi_type == mihomo_main.rule_type ? dpo->dpoi_index : INDEX_INVALID;
}

void domain_bind_paths (domain_table_t *p);
void domain_unbind_paths (domain_table_t *p);

static_always_inline bool
mihomo_should_sniff (domain_policy_t *p, ip4_header_t *ip, bool mapped)
{
  if (ip->protocol != IP_PROTOCOL_TCP || !mihomo_main.sniff_enabled ||
      p->first_domain >= p->fallback)
    return false;
  tcp_header_t *tcp = ip4_next_header (ip);
  if (!mihomo_main.sniff_enabled (clib_net_to_host_u16 (tcp->dst_port), mapped))
    return false;
  return mapped || p->first_domain < domain_ip_rank (p, ip->dst_address, false);
}
