/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <mihomo_dns/resolver.h>
#include <vnet/fib/domain_fib.h>
#include <mihomo_dns/mihomo_dns.api_types.h>

#define DNS_POLICY_PAGE	 96
#define DNS_POLICY_LIMIT (1u << 17)
#define DNS_GEO_BATCH	 1024

typedef struct
{
  domain_fib_index_t *staged;
  u32 fib;
  u32 *ranks;
} dns_domain_index_t;

/* Offsets survive vector growth and the handoff from staging to the FIB. */
typedef struct
{
  union
  {
    u32 offset;
    ip4_address_t address;
  };
  u8 length, kind, resolver_id;
  bool fallback;
} dns_policy_rule_t;
STATIC_ASSERT_SIZEOF (dns_policy_rule_t, 8);

typedef struct
{
  u8 normal_id, direct_id, fallback_id, dependencies;
  bool direct_follow;
  dns_domain_index_t full, tail;
  uword *prefixes;
  u64 lengths;
  u32 *patterns;
  u64 bytes;
  void *database;
  void **scratch;
  u8 *expressions;
  dns_policy_rule_t *rules;
  vl_api_ip4_prefix_t *geo;
} dns_policy_t;

extern dns_policy_t dns_policy;
extern uword *dns_geo_readers;

void dns_rules_encode (vl_api_mihomo_dns_policy_rule_t *out, u32 offset, u32 count);
int dns_rules_append (vl_api_mihomo_dns_rules_append_t *mp);
int dns_geo_append (vl_api_mihomo_dns_geo_append_t *mp);
void dns_geo_abort (u32 client);
void dns_policy_publish (dns_policy_t *next);
int dns_policy_replace (vl_api_mihomo_dns_policy_replace_t *mp, dns_resolver_t *groups);
int dns_configure_policy (dns_resolver_t *groups, u32 capacity, dns_policy_t *next);
void dns_policy_free (dns_policy_t *policy);
bool dns_policy_equal (const dns_policy_t *a, const dns_policy_t *b);
void dns_policy_select (dns_worker_t *worker, dns_entry_t *entry, const dns_key_t *key);
bool dns_policy_filtered (ip4_address_t address);
