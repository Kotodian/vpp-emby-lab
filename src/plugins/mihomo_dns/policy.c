/* SPDX-License-Identifier: Apache-2.0 */
#include <mihomo_dns/policy.h>
#include <vnet/fib/domain_fib.h>
#include <vlib/api/api.h>
#include <vlib/stats/stats.h>

#ifdef MIHOMO_HAVE_HS
#include <hs/hs.h>
#endif

#define DNS_GEO_LIMIT (1u << 17)
#define DNS_GEO_IDLE  30
/* Includes compact rules, expression strings, both domain indexes, GeoIP, compiled
   patterns and worker scratch. Bound input count before allocation. */
#define DNS_POLICY_RESIDENT (96ULL << 20)
#define DNS_POLICY_PEAK	    (160ULL << 20)
#define DNS_PATTERN_BYTES   (8ULL << 20)

enum
{
  DNS_EXACT = 1,
  DNS_SUFFIX,
  DNS_SUBDOMAIN,
  DNS_CHILD,
  DNS_CIDR,
  DNS_KEYWORD,
  DNS_REGEX,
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
  domain_fib_index_free (index->staged);
  vec_free (index->ranks);
}

void
dns_policy_free (dns_policy_t *policy)
{
  free_index (&policy->full);
  free_index (&policy->tail);
#ifdef MIHOMO_HAVE_HS
  void **scratch;
  vec_foreach (scratch, policy->scratch)
    hs_free_scratch (*scratch);
  hs_free_database (policy->database);
#endif
  vec_free (policy->scratch);
  vec_free (policy->patterns);
  vec_free (policy->expressions);
  vec_free (policy->rules);
  vec_free (policy->geo);
  hash_free (policy->prefixes);
  *policy = (dns_policy_t) {};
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

static int check_budget (dns_policy_t *p, u64 prefix_bytes, u64 patterns);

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
  int rv = check_budget (&upload.staged, 0, 0);
  if (rv)
    {
      discard ();
      return rv;
    }
  if (!mp->offset)
    vlib_process_signal_event (vlib_get_main (), dns_geo_expiry_node.index, 1, 0);
  dns_policy_account ();
  return 0;
}

/* A child wildcard is an exact lookup after removing one label.
   A subdomain wildcard is a suffix lookup on that same tail. */
static int
add_domain (dns_policy_t *p, vl_api_mihomo_dns_policy_rule_t *rule, dns_policy_rule_t *stored,
	    u32 rank, u32 capacity)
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
  if (!idx->staged)
    idx->staged = domain_fib_index_alloc (capacity);
  domain_fib_index_t *table = idx->staged;
  u8 kind =
    rule->kind == DNS_EXACT || rule->kind == DNS_CHILD ? DOMAIN_FIB_EXACT : DOMAIN_FIB_SUFFIX;
  int rv = domain_fib_index_add (table, kind, rule->pattern, len);
  if (rv)
    return rv;
  vec_add1 (idx->ranks, rank);
  const domain_fib_key_t *key = vec_end (table->keys) - 1;
  stored->offset = key->offset;
  stored->length = key->length;
  u32 first = key->canonical;
  idx->ranks[first] = clib_min (idx->ranks[first], rank);
  return 0;
}

/* Build private indexes as pages arrive. Only bind a VPP domain table
   once the client has provided the complete resolver configuration. */
static void
publish_index (dns_domain_index_t *idx)
{
  if (!idx->staged)
    return;
  idx->fib = 1 + fib_table_create_and_lock (FIB_PROTOCOL_DOMAIN, FIB_SOURCE_SPECIAL, "mihomo-dns");
  domain_fib_get (idx->fib - 1)->index = idx->staged;
  idx->staged = 0;
}

static void
detach_index (dns_domain_index_t *idx)
{
  if (!idx->fib)
    return;
  domain_fib_t *fib = domain_fib_get (idx->fib - 1);
  idx->staged = fib->index;
  fib->index = 0;
  fib_table_unlock (idx->fib - 1, FIB_PROTOCOL_DOMAIN, FIB_SOURCE_SPECIAL);
  idx->fib = 0;
}

/* The caller owns the old allocations after the swap. */
void
dns_policy_publish (dns_policy_t *next)
{
  publish_index (&next->full);
  publish_index (&next->tail);
  detach_index (&dns_policy.full);
  detach_index (&dns_policy.tail);
  dns_policy_t old = dns_policy;
  dns_policy = *next;
  *next = old;
  hash_free (dns_geo_readers);
  discard ();
}

static u64
index_bytes (dns_domain_index_t *idx)
{
  domain_fib_index_t *index = idx->staged;
  if (!index)
    return 0;
  u64 bytes = sizeof (*index) + vec_mem_size (idx->ranks) + vec_mem_size (index->keys) +
	      vec_mem_size (index->strings);
  for (clib_bihash_alloc_chunk_8_8_t *chunk = index->names.chunks; chunk; chunk = chunk->next)
    bytes += chunk->size;
  return bytes;
}

static int
check_budget (dns_policy_t *p, u64 prefix_bytes, u64 patterns)
{
  /* Indirect buckets round up to a power of two. Avoid a full hash walk
     on every page by charging two key/value pairs per distinct prefix. */
  if (!prefix_bytes && p->prefixes)
    prefix_bytes = vec_mem_size (p->prefixes) + 4 * sizeof (uword) * hash_elts (p->prefixes);
  p->bytes = vec_mem_size (p->rules) + vec_mem_size (p->geo) + vec_mem_size (p->patterns) +
	     vec_mem_size (p->expressions) + vec_mem_size (p->scratch) + prefix_bytes +
	     index_bytes (&p->full) + index_bytes (&p->tail) + patterns;
  if (p->bytes <= DNS_POLICY_RESIDENT && p->bytes + dns_policy.bytes <= DNS_POLICY_PEAK)
    return 0;
  failures++;
  dns_policy_account ();
  return VNET_API_ERROR_LIMIT_EXCEEDED;
}

static int
index_rules (dns_policy_t *p, vl_api_mihomo_dns_policy_rule_t *rules, u32 count, u32 capacity)
{
  for (u32 i = 0; i < count; i++)
    {
      vl_api_mihomo_dns_policy_rule_t *r = rules + i;
      if (!r->kind || r->kind > DNS_REGEX)
	return VNET_API_ERROR_INVALID_VALUE;
      dns_policy_rule_t stored = { .kind = r->kind,
				   .resolver_id = r->resolver_id,
				   .fallback = r->fallback };
      u32 rank = vec_len (p->rules) + (r->fallback ? DNS_POLICY_LIMIT : 0);
      if (r->kind == DNS_CIDR)
	{
	  if (!r->fallback || r->pattern[0] || !add_prefix (p, &r->prefix, DNS_FILTER))
	    return VNET_API_ERROR_INVALID_VALUE;
	  clib_memcpy_fast (&stored.address, r->prefix.address, sizeof (stored.address));
	  stored.length = r->prefix.len;
	}
      else if (r->kind >= DNS_KEYWORD)
	{
	  if (!r->pattern[0] || r->pattern[sizeof (r->pattern) - 1])
	    return VNET_API_ERROR_INVALID_VALUE;
	  if (vec_len (p->patterns) >= 256)
	    return VNET_API_ERROR_LIMIT_EXCEEDED;
	  stored.offset = vec_len (p->expressions);
	  stored.length = strlen ((char *) r->pattern);
	  vec_add (p->expressions, r->pattern, stored.length + 1);
	  vec_add1 (p->patterns, rank);
	}
      else
	{
	  int rv = add_domain (p, r, &stored, rank, capacity);
	  if (rv)
	    return rv;
	}
      vec_add1 (p->rules, stored);
    }
  return 0;
}

static const u8 *
domain_strings (const dns_domain_index_t *idx)
{
  const domain_fib_index_t *index = idx->fib ? domain_fib_get (idx->fib - 1)->index : idx->staged;
  return index ? index->strings : 0;
}

void
dns_rules_encode (vl_api_mihomo_dns_policy_rule_t *out, u32 offset, u32 count)
{
  const dns_policy_t *p = &dns_policy;
  clib_memset (out, 0, count * sizeof (*out));
  for (u32 i = 0; i < count; i++)
    {
      const dns_policy_rule_t *r = &p->rules[offset + i];
      out[i].kind = r->kind;
      out[i].resolver_id = r->resolver_id;
      out[i].fallback = r->fallback;
      if (r->kind == DNS_CIDR)
	{
	  clib_memcpy_fast (out[i].prefix.address, &r->address, sizeof (r->address));
	  out[i].prefix.len = r->length;
	  continue;
	}
      const u8 *strings = r->kind >= DNS_KEYWORD ?
			    p->expressions :
			    domain_strings (r->kind >= DNS_SUBDOMAIN ? &p->tail : &p->full);
      clib_memcpy_fast (out[i].pattern, strings + r->offset, r->length);
    }
}

int
dns_rules_append (vl_api_mihomo_dns_rules_append_t *mp)
{
  f64 now = vlib_time_now (vlib_get_main ());
  if (upload.expires && upload.expires <= now)
    discard ();
  if (upload.expires && upload.client != mp->client_index)
    return VNET_API_ERROR_RSRC_IN_USE;
  dns_policy_t *p = &upload.staged;
  if (!mp->offset && (!mp->count || vec_len (p->rules)))
    {
      discard ();
      if (!mp->count)
	return 0;
    }
  if (mp->count > DNS_POLICY_PAGE || mp->offset > DNS_POLICY_LIMIT - mp->count)
    {
      failures++;
      discard ();
      return VNET_API_ERROR_LIMIT_EXCEEDED;
    }
  if (!mp->count || mp->offset != vec_len (p->rules))
    {
      discard ();
      return VNET_API_ERROR_INVALID_VALUE;
    }
  if (!upload.expires)
    vlib_process_signal_event (vlib_get_main (), dns_geo_expiry_node.index, 1, 0);
  upload.client = mp->client_index;
  upload.expires = now + DNS_GEO_IDLE;
  int rv = index_rules (p, mp->rules, mp->count, DNS_POLICY_LIMIT);
  if (!rv)
    rv = check_budget (p, 0, 0);
  if (rv)
    discard ();
  return rv;
}

#ifdef MIHOMO_HAVE_HS
static int
pattern_hit (unsigned id, unsigned long long from, unsigned long long to, unsigned flags, void *ctx)
{
  u32 *best = ctx;
  *best = clib_min (*best, id);
  return !*best;
}
#endif

static int
compile_patterns (dns_policy_t *p)
{
  u64 prefix_bytes = hash_bytes (p->prefixes);
  int rv = check_budget (p, prefix_bytes, 0);
  if (rv || !p->patterns)
    return rv;
#ifdef MIHOMO_HAVE_HS
  const char **expressions = 0;
  u32 *flags = 0;
  u32 *rank;
  vec_foreach (rank, p->patterns)
    {
      dns_policy_rule_t *r = p->rules + (*rank % DNS_POLICY_LIMIT);
      u8 *expr = 0;
      for (u8 *c = p->expressions + r->offset; *c; c++)
	{
	  if (r->kind == DNS_KEYWORD && strchr ("\\.^$|?*+()[]{}", *c))
	    vec_add1 (expr, '\\');
	  vec_add1 (expr, *c);
	}
      vec_add1 (expr, 0);
      vec_add1 (expressions, (const char *) expr);
      vec_add1 (flags, HS_FLAG_SINGLEMATCH | HS_FLAG_ALLOWEMPTY);
    }
  hs_compile_error_t *error = 0;
  hs_database_t *db = 0;
  int result = hs_compile_multi (expressions, flags, p->patterns, vec_len (p->patterns),
				 HS_MODE_BLOCK, 0, &db, &error);
  hs_free_compile_error (error);
  for (u32 i = 0; i < vec_len (expressions); i++)
    {
      u8 *expr = (u8 *) expressions[i];
      vec_free (expr);
    }
  vec_free (expressions);
  vec_free (flags);
  if (result != HS_SUCCESS)
    return VNET_API_ERROR_INVALID_VALUE;
  p->database = db;
  size_t bytes;
  if (hs_database_size (db, &bytes) != HS_SUCCESS || bytes > DNS_PATTERN_BYTES)
    return VNET_API_ERROR_LIMIT_EXCEEDED;
  for (u32 i = 0; i < vlib_get_n_threads (); i++)
    {
      hs_scratch_t *scratch = 0;
      if (hs_alloc_scratch (db, &scratch) != HS_SUCCESS)
	return VNET_API_ERROR_NO_MEMORY;
      vec_add1 (p->scratch, scratch);
      size_t size;
      if (hs_scratch_size (scratch, &size) != HS_SUCCESS || size > DNS_PATTERN_BYTES - bytes)
	return VNET_API_ERROR_LIMIT_EXCEEDED;
      bytes += size;
    }
  return check_budget (p, prefix_bytes, bytes);
#else
  return VNET_API_ERROR_UNSUPPORTED;
#endif
}

bool
dns_policy_equal (const dns_policy_t *a, const dns_policy_t *b)
{
  return a->normal_id == b->normal_id && a->direct_id == b->direct_id &&
	 a->direct_follow == b->direct_follow && a->fallback_id == b->fallback_id &&
	 vec_is_equal (a->rules, b->rules) && vec_is_equal (a->geo, b->geo) &&
	 vec_is_equal (a->expressions, b->expressions) &&
	 vec_is_equal (domain_strings (&a->full), domain_strings (&b->full)) &&
	 vec_is_equal (domain_strings (&a->tail), domain_strings (&b->tail));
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
  if (mp->geo_count || mp->staged_count)
    {
      if (vec_len (upload.staged.geo) != mp->geo_count || (mp->geo_count && !mp->fallback_id) ||
	  vec_len (upload.staged.rules) != mp->staged_count || (mp->staged_count && mp->count))
	goto done;
      next = upload.staged;
      upload.staged = (dns_policy_t) {};
    }
  else if (upload.expires)
    discard (); /* Inline replacement supersedes this client's staged pages. */
  if (!mp->endpoint_count)
    {
      if (!mp->normal_id && !mp->direct_id && !mp->fallback_id && !mp->direct_follow &&
	  !mp->count && !mp->staged_count)
	rv = dns_configure (groups, 0);
      goto done;
    }
  if (mp->count > DNS_POLICY_PAGE)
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
  if (mp->count)
    {
      rv = index_rules (&next, mp->rules, mp->count, mp->count);
      if (rv)
	goto done;
    }
  dns_policy_rule_t *r;
  vec_foreach (r, next.rules)
    {
      if (r->fallback ? (!next.fallback_id || r->resolver_id) :
			!configured (groups, r->resolver_id))
	{
	  rv = VNET_API_ERROR_INVALID_VALUE;
	  goto done;
	}
      if (!r->fallback)
	next.dependencies |= 1 << r->resolver_id;
    }
  rv = compile_patterns (&next);
  if (rv)
    goto done;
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
  if (p->full.fib || p->tail.fib || p->database)
    {
      char name[254];
      u32 i = dns_key_to_name (key, name);
      if (p->full.fib)
	best = domain_fib_lookup (p->full.fib - 1, name, p->full.ranks, best);
#ifdef MIHOMO_HAVE_HS
      if (best && p->database)
	hs_scan (p->database, name, i - 1, 0, p->scratch[vlib_get_thread_index ()], pattern_hit,
		 &best);
#endif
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
