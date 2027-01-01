/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <mihomo/mihomo.h>
#include <vnet/tcp/tcp_packet.h>
#include <vnet/fib/domain_fib.h>

#define DOMAIN_LIMIT 2048
enum
{
  DOMAIN_EXACT = DOMAIN_FIB_EXACT,
  DOMAIN_SUFFIX,
  DOMAIN_KEYWORD,
  DOMAIN_REGEX,
  DOMAIN_IP,
  DOMAIN_NO_RESOLVE,
  DOMAIN_MATCH,
  DOMAIN_NETWORK,
  DOMAIN_DST_PORT,
  DOMAIN_SRC_PORT,
  DOMAIN_AND,
  DOMAIN_OR,
  DOMAIN_NOT,
  DOMAIN_IP_SET,
};

typedef vl_api_mihomo_domain_key_t domain_key_t;
typedef vl_api_mihomo_domain_entry_t domain_entry_t;

/* The main thread owns references. Published databases are immutable
   and each VPP thread serially uses its own block-scan scratch. */
typedef struct
{
  void *database;
  void **scratch;
  u32 refs;
  u64 bytes;
} domain_program_t;

/* IDs are local to an immutable domain table. A policy maps each ID to
   its earliest terminal rule, independently of scan or hash order. */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cache0);
  index_t *groups;
  bool managed;
  domain_fib_index_t *index;
  u32 id;
  u64 charge;
  domain_program_t *program;
  u32 *pattern_ids;
} domain_table_t;

typedef struct
{
  u32 domain_index;
  index_t group;
  union
  {
    ip4_address_t address;
    u32 fib_slot;
  };
  u8 len, kind;
  u16 reserved;
} domain_slot_t;

STATIC_ASSERT_SIZEOF (domain_slot_t, 16);

typedef struct
{
  u32 first, last;
} domain_ip_range_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cache0);
  u32 *rank;
  dpo_id_t *rules;
  u32 table_index, first_ip, fallback, first_domain;
  u32 fib;
  u32 id;
  domain_slot_t *entries;
  u32 first_suffix, first_pattern;
  CLIB_CACHE_LINE_ALIGN_MARK (cache1);
  uword *ip_ranks;
  u64 charge;
  u32 *ends, *roots, *nested;
  domain_ip_range_t *ranges;
} domain_policy_t;

STATIC_ASSERT_SIZEOF (domain_table_t, CLIB_CACHE_LINE_BYTES);
STATIC_ASSERT_OFFSET_OF (domain_policy_t, ip_ranks, CLIB_CACHE_LINE_BYTES);
STATIC_ASSERT_OFFSET_OF (domain_policy_t, rank, 0);

extern domain_table_t *domain_tables;
extern domain_policy_t *domain_policies;
extern u32 *domain_by_fib;

static_always_inline u32
domain_slot_count (const domain_table_t *t)
{
  return t->index && t->managed ? vec_len (t->index->slot_keys) : vec_len (t->groups);
}

static_always_inline domain_policy_t *
domain_policy_get (u32 fib)
{
  if (fib >= vec_len (domain_by_fib) || !domain_by_fib[fib])
    return 0;
  return pool_elt_at_index (domain_policies, domain_by_fib[fib] - 1);
}

/* Nested predicates are evaluated separately and cannot win a lookup. */
static_always_inline void
domain_rank_terminal (domain_policy_t *p, u32 id, u32 pos)
{
  p->rank[id] = clib_min (p->rank[id], pos);
  u8 kind = p->entries[pos].kind;
  if (kind == DOMAIN_SUFFIX)
    p->first_suffix = clib_min (p->first_suffix, pos);
  else if (kind == DOMAIN_KEYWORD || kind == DOMAIN_REGEX)
    p->first_pattern = clib_min (p->first_pattern, pos);
}

int domain_prepare_logic (domain_policy_t *p, domain_table_t *t);
u64 domain_nested_matches (domain_policy_t *p, const char *name);
u32 domain_evaluate (domain_policy_t *p, u32 index, u32 best, u64 matches, ip4_address_t address,
		     bool mapped, bool resolved);
u32 domain_evaluate_tcp (domain_policy_t *p, ip4_address_t address, u16 dst_port, const char *name);
int domain_table_replace (u32 id, domain_key_t *keys, u32 count);
int domain_policy_replace (u32 id, u32 table_id, domain_entry_t *entries, u32 count);
static_always_inline domain_fib_query_t
domain_query (const domain_policy_t *p, const char *name)
{
  return (domain_fib_query_t) { .fi = p->table_index,
				.name = name,
				.ranks = p->rank,
				.best = p->fallback,
				.first_suffix = p->first_suffix,
				.first_pattern = p->first_pattern };
}

static_always_inline u32
domain_lookup (domain_policy_t *p, const char *name)
{
  domain_fib_query_t query = domain_query (p, name);
  domain_fib_lookup_batch (&query, 1);
  return query.best;
}
u32 domain_ip_rank (domain_policy_t *p, ip4_address_t address, bool resumed);
static_always_inline index_t
domain_rule (domain_policy_t *p, u32 rank)
{
  if (rank >= vec_len (p->entries))
    return INDEX_INVALID;
  domain_slot_t *entry = p->entries + rank;
  const dpo_id_t *dpo = entry->kind <= DOMAIN_REGEX ?
			  domain_fib_forwarding_lookup (p->table_index, entry->fib_slot) :
			  p->rules + rank;
  return dpo && dpo->dpoi_type == mihomo_main.rule_type ? dpo->dpoi_index : INDEX_INVALID;
}

static_always_inline bool
mihomo_should_sniff (domain_policy_t *p, u32 index, ip4_header_t *ip, const char *name)
{
  bool mapped = name != 0;
  if (ip->protocol != IP_PROTOCOL_TCP || p->first_domain >= p->fallback)
    return false;
  tcp_header_t *tcp = ip4_next_header (ip);
  if (!mihomo_sniff_enabled (clib_net_to_host_u16 (tcp->dst_port), ip->dst_address, name))
    return false;
  /* A terminal rule before the first domain predicate can decide the
     SYN without accepting a stream. Pending DNS still needs the name. */
  if (p->ends)
    return !vec_len (p->roots) || p->roots[0] >= p->first_domain ||
	   domain_evaluate (p, index, p->first_domain, 0, ip->dst_address, mapped, !mapped) >=
	     p->first_domain;
  return mapped || p->first_domain < domain_ip_rank (p, ip->dst_address, false);
}

void domain_encode_key (domain_table_t *t, u32 i, domain_key_t *key);
void domain_encode_entry (domain_slot_t *slot, domain_entry_t *entry);
int domain_target_group (const u8 *name, index_t *group);
int domain_add_key (domain_table_t *t, domain_key_t *key, index_t group);
int domain_decode_entry (domain_slot_t *slot, domain_entry_t *entry);
int domain_compile (domain_table_t *t);
void domain_free_table (domain_table_t *t);
void domain_free_policy (domain_policy_t *p);
int domain_prepare_policy (domain_policy_t *p, domain_table_t *t);
void domain_publish (domain_table_t *t, domain_policy_t *p, domain_table_t *retired);
bool mihomo_ruleset_active (u32 id);

#define RULESET_PAGE 32
int ruleset_begin (vl_api_mihomo_ruleset_begin_t *mp, u64 *handle);
int ruleset_append (vl_api_mihomo_ruleset_append_t *mp);
int ruleset_finish (u32 client, u64 handle, bool commit);
int ruleset_get (vl_api_mihomo_ruleset_get_t *mp, vl_api_mihomo_ruleset_get_reply_t *reply);

/* Shared pool occupancy estimates. Exact variable string and Hyperscan
   byte counts are added once per allocation. */
/* Heap-backed bihash allocates its first chunk even for a single key. */
#define RULESET_INDEX_BYTES  (128ULL << 10)
#define RULESET_KEY_BYTES    128ULL
#define RULESET_ROUTE_BYTES  (272ULL + 2 * sizeof (vlib_counter_t) * vlib_num_workers ())
#define RULESET_DOMAIN_BYTES (RULESET_KEY_BYTES + RULESET_ROUTE_BYTES)
#define RULESET_POLICY_BYTES 32ULL
#define RULESET_ACTION_BYTES 128ULL

/* Nested predicates have no forwarding DPO. Reserve space for a range
   and vector growth for IP set members. */
static_always_inline u64
domain_slot_charge (const domain_slot_t *slot)
{
  if (slot->group != INDEX_INVALID)
    return RULESET_ACTION_BYTES;
  if (slot->kind == DOMAIN_IP || slot->kind == DOMAIN_NO_RESOLVE)
    return 2 * sizeof (domain_ip_range_t);
  return 0;
}

#define RULESET_FIB_BYTES 768ULL
int ruleset_check_budget (u64 replaced, u64 next, u64 temporary);
int ruleset_check_publish (u64 replaced, u64 next, u64 temporary, domain_table_t *old,
			   domain_table_t *table);
int ruleset_check_workspace (u64 bytes);
void ruleset_account_change (u64 replaced, u64 next);
static inline u64
domain_private_program_bytes (domain_table_t *t)
{
  return t && t->program && t->program->refs == 1 ? t->program->bytes : 0;
}
