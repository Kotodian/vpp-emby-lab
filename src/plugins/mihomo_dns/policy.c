/* SPDX-License-Identifier: Apache-2.0 */
#include <mihomo_dns/policy.h>
#include <vnet/fib/domain_fib.h>
#include <vlib/api/api.h>
#include <vlib/stats/stats.h>

#define DNS_GEO_LIMIT (1u << 17)
#define DNS_GEO_IDLE  30

enum
{
  DNS_EXACT = 1,
  DNS_SUFFIX,
  DNS_SUBDOMAIN,
  DNS_CHILD,
  DNS_CIDR,
};

enum
{
  DNS_FILTER = 1,
  DNS_GEO = 2,
};

dns_policy_t dns_policy;
uword *dns_geo_readers;

/* One API client at a time stages the replacement GeoIP filter.
   Build the prefix index incrementally on main, outside the worker barrier. */
typedef struct
{
  u32 client;
  f64 expires;
  dns_policy_t staged;
} dns_upload_t;

static dns_upload_t upload;
static u32 staged_stat, geo_stat, failed_stat;
static u64 failures;

static void
dns_policy_account (void)
{
  vlib_stats_set_gauge (staged_stat, vec_len (upload.staged.geo));
  vlib_stats_set_gauge (geo_stat, vec_len (dns_policy.geo));
  vlib_stats_set_gauge (failed_stat, failures);
}

static clib_error_t *
policy_init (vlib_main_t *vm)
{
  staged_stat = vlib_stats_add_gauge ("/mihomo/dns/staged-prefixes");
  geo_stat = vlib_stats_add_gauge ("/mihomo/dns/geo-prefixes");
  failed_stat = vlib_stats_add_gauge ("/mihomo/dns/policy-limit-errors");
  return 0;
}

VLIB_INIT_FUNCTION (policy_init);

static void
free_index (dns_domain_index_t *index)
{
  if (index->fib)
    fib_table_unlock (index->fib - 1, FIB_PROTOCOL_DOMAIN, FIB_SOURCE_SPECIAL);
  vec_free (index->ranks);
}

void
dns_policy_free (dns_policy_t *policy)
{
  free_index (&policy->full);
  free_index (&policy->tail);
  vec_free (policy->rules);
  vec_free (policy->geo);
  hash_free (policy->prefixes);
  *policy = (dns_policy_t){};
}

static void
discard (void)
{
  dns_policy_free (&upload.staged);
  upload.expires = 0;
  dns_policy_account ();
}

void
dns_geo_abort (u32 client)
{
  if (upload.expires && upload.client == client)
    discard ();
}

void
dns_policy_published (void)
{
  hash_free (dns_geo_readers);
  discard ();
}

static clib_error_t *
reap (u32 client)
{
  hash_unset (dns_geo_readers, client);
  dns_geo_abort (client);
  return 0;
}

VL_MSG_API_REAPER_FUNCTION (reap);

static uword
expire (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  while (1)
    {
      f64 now = vlib_time_now (vm);
      if (upload.expires && upload.expires <= now)
	discard ();
      if (upload.expires)
	vlib_process_wait_for_event_or_clock (vm, upload.expires - now);
      else
	vlib_process_wait_for_event (vm);
      vlib_process_get_events (vm, 0);
    }
  return 0;
}

VLIB_REGISTER_NODE (dns_geo_expiry_node, static) = {
  .name = "mihomo-dns-geo-expiry",
  .type = VLIB_NODE_TYPE_PROCESS,
  .function = expire,
};

static bool
add_prefix (dns_policy_t *p, const vl_api_ip4_prefix_t *prefix, u32 flag)
{
  ip4_address_t ip;
  clib_memcpy_fast (&ip, prefix->address, sizeof (ip));
  u32 len = prefix->len;
  if (len > 32 || (ip.as_u32 & ~ip4_main.fib_masks[len]))
    return false;
  u64 key = ((u64) len << 32) | ip.as_u32;
  uword *value = hash_get (p->prefixes, key);
  if (value)
    *value |= flag;
  else
    hash_set (p->prefixes, key, flag);
  p->lengths |= 1ULL << len;
  return true;
}

int
dns_geo_append (vl_api_mihomo_dns_geo_append_t *mp)
{
  f64 now = vlib_time_now (vlib_get_main ());
  if (upload.expires && upload.expires <= now)
    discard ();
  if (upload.expires && upload.client != mp->client_index)
    return VNET_API_ERROR_RSRC_IN_USE;
  if (!mp->offset)
    discard ();
  if (mp->count > DNS_GEO_BATCH || mp->offset > DNS_GEO_LIMIT - mp->count)
    {
      failures++;
      discard ();
      return VNET_API_ERROR_LIMIT_EXCEEDED;
    }
  if (!mp->count && !mp->offset)
    return 0;
  if (!mp->count || mp->offset != vec_len (upload.staged.geo))
    {
      discard ();
      return VNET_API_ERROR_INVALID_VALUE;
    }
  upload.client = mp->client_index;
  upload.expires = now + DNS_GEO_IDLE;
  for (u32 i = 0; i < mp->count; i++)
    if (!add_prefix (&upload.staged, mp->prefixes + i, DNS_GEO))
      {
	discard ();
	return VNET_API_ERROR_INVALID_VALUE;
      }
  vec_add (upload.staged.geo, mp->prefixes, mp->count);
  if (!mp->offset)
    vlib_process_signal_event (vlib_get_main (), dns_geo_expiry_node.index, 1, 0);
  dns_policy_account ();
  return 0;
}

/* A child wildcard is an exact lookup after removing one label.
   A subdomain wildcard is a suffix lookup on that same tail. */
static int
add_domain (dns_policy_t *p, vl_api_mihomo_dns_policy_rule_t *rule, u32 rank)
{
  u8 wire[255];
  u32 len = strnlen ((char *) rule->pattern, sizeof (rule->pattern));
  if (!len || len == sizeof (rule->pattern) || rule->pattern[len - 1] == '.' ||
      !dns_encode_name ((char *) rule->pattern, wire))
    return VNET_API_ERROR_INVALID_VALUE;
  for (u32 i = 0; i < len; i++)
    if (rule->pattern[i] >= 'A' && rule->pattern[i] <= 'Z')
      rule->pattern[i] += 'a' - 'A';
  dns_domain_index_t *idx = rule->kind >= DNS_SUBDOMAIN ? &p->tail : &p->full;
  if (!idx->fib)
    {
      idx->fib =
	1 + fib_table_create_and_lock (FIB_PROTOCOL_DOMAIN, FIB_SOURCE_SPECIAL, "mihomo-dns");
      domain_fib_get (idx->fib - 1)->index = domain_fib_index_alloc (vec_len (p->rules));
    }
  domain_fib_index_t *table = domain_fib_get (idx->fib - 1)->index;
  u8 kind =
    rule->kind == DNS_EXACT || rule->kind == DNS_CHILD ? DOMAIN_FIB_EXACT : DOMAIN_FIB_SUFFIX;
  int rv = domain_fib_index_add (table, kind, rule->pattern, len);
  if (rv)
    return rv;
  vec_add1 (idx->ranks, rank);
  u32 first = vec_end (table->keys)[-1].canonical;
  idx->ranks[first] = clib_min (idx->ranks[first], rank);
  return 0;
}

bool
dns_policy_equal (const dns_policy_t *a, const dns_policy_t *b)
{
  return a->normal_id == b->normal_id && a->direct_id == b->direct_id &&
	 a->direct_follow == b->direct_follow && a->fallback_id == b->fallback_id &&
	 vec_is_equal (a->rules, b->rules) && vec_is_equal (a->geo, b->geo);
}

static bool
configured (dns_resolver_t *groups, u8 id)
{
  return id < DNS_MAX_RESOLVERS && groups[id].endpoints;
}

int
dns_policy_replace (vl_api_mihomo_dns_policy_replace_t *mp, dns_resolver_t *groups)
{
  if (upload.expires && upload.expires <= vlib_time_now (vlib_get_main ()))
    discard ();
  if (upload.expires && upload.client != mp->client_index)
    return VNET_API_ERROR_RSRC_IN_USE;
  dns_policy_t next = {};
  int rv = VNET_API_ERROR_INVALID_VALUE;
  if (mp->geo_count)
    {
      if (vec_len (upload.staged.geo) != mp->geo_count || !mp->fallback_id)
	goto done;
      next = upload.staged;
      upload.staged = (dns_policy_t){};
    }
  if (!mp->endpoint_count)
    {
      if (!mp->normal_id && !mp->direct_id && !mp->fallback_id && !mp->direct_follow && !mp->count)
	rv = dns_configure (groups, 0);
      goto done;
    }
  if (mp->count > DNS_POLICY_LIMIT)
    {
      failures++;
      rv = VNET_API_ERROR_LIMIT_EXCEEDED;
      dns_policy_account ();
      goto done;
    }
  if (!configured (groups, mp->normal_id) ||
      (mp->direct_id && (!configured (groups, mp->direct_id) || mp->direct_id == mp->normal_id)) ||
      (mp->direct_follow && !mp->direct_id) ||
      (mp->fallback_id && (!configured (groups, mp->fallback_id) ||
			   mp->fallback_id == mp->normal_id || mp->fallback_id == mp->direct_id)))
    goto done;
  next.normal_id = mp->normal_id;
  next.direct_id = mp->direct_id;
  next.direct_follow = mp->direct_follow;
  next.fallback_id = mp->fallback_id;
  next.dependencies = 1 << next.normal_id;
  if (next.direct_follow)
    next.dependencies |= 1 << next.direct_id;
  if (next.fallback_id)
    next.dependencies |= 1 << next.fallback_id;
  vec_add (next.rules, mp->rules, mp->count);
  for (u32 i = 0; i < mp->count; i++)
    {
      vl_api_mihomo_dns_policy_rule_t *r = next.rules + i;
      if (!r->kind || r->kind > DNS_CIDR ||
	  (r->fallback ? (!next.fallback_id || r->resolver_id) :
			 !configured (groups, r->resolver_id)))
	goto done;
      if (r->kind == DNS_CIDR)
	{
	  if (!r->fallback || r->pattern[0] || !add_prefix (&next, &r->prefix, DNS_FILTER))
	    goto done;
	  continue;
	}
      if (!r->fallback)
	next.dependencies |= 1 << r->resolver_id;
      int err = add_domain (&next, r, i + (r->fallback ? DNS_POLICY_LIMIT : 0));
      if (err)
	{
	  rv = err;
	  goto done;
	}
    }
  rv = dns_configure_policy (groups, mp->capacity, &next);
done:
  dns_policy_free (&next);
  dns_geo_abort (mp->client_index);
  return rv;
}

void
dns_policy_select (dns_worker_t *worker, dns_entry_t *entry, const dns_key_t *key)
{
  const dns_policy_t *p = &dns_policy;
  bool normal = key->resolver_id == p->normal_id;
  if (!normal && !(p->direct_follow && key->resolver_id == p->direct_id))
    return;
  u32 best = ~0;
  if (p->full.fib || p->tail.fib)
    {
      char name[254];
      u32 i = 0;
      while (key->name[i])
	{
	  u32 len = key->name[i];
	  if (i)
	    name[i - 1] = '.';
	  clib_memcpy_fast (name + i, key->name + i + 1, len);
	  i += len + 1;
	}
      name[i - 1] = 0;
      if (p->full.fib)
	best = domain_fib_lookup (p->full.fib - 1, name, p->full.ranks, best);
      u32 tail = 1 + key->name[0];
      if (p->tail.fib && tail < i)
	best = domain_fib_lookup (p->tail.fib - 1, name + tail, p->tail.ranks, best);
    }
  if (best < DNS_POLICY_LIMIT)
    {
      entry->resolver_id = p->rules[best].resolver_id;
      dns_count (worker, policy_hits);
    }
  else if (normal && p->fallback_id)
    {
      if (best != ~0u)
	{
	  entry->resolver_id = p->fallback_id;
	  dns_count (worker, fallback_queries);
	}
      else
	entry->fallback = p->fallback_id;
    }
}

bool
dns_policy_filtered (ip4_address_t address)
{
  const dns_policy_t *p = &dns_policy;
  u32 flags = 0, len;
  foreach_set_bit_index (len, p->lengths)
    {
      u64 key = ((u64) len << 32) | (address.as_u32 & ip4_main.fib_masks[len]);
      uword *value = hash_get (p->prefixes, key);
      if (value)
	flags |= *value;
    }
  return (flags & DNS_FILTER) || (p->geo && !(flags & DNS_GEO));
}
