/* SPDX-License-Identifier: Apache-2.0 */
#include <mihomo/policy/domain.h>
#include <vnet/dpo/load_balance.h>
#include <vnet/fib/ip4_fib.h>
#include <vnet/ip/ip.h>
#ifdef MIHOMO_HAVE_HS
#include <hs/hs.h>
#endif

domain_table_t *domain_tables;
domain_policy_t *domain_policies;
u32 *domain_by_fib;
static u32 generation;

static inline bool
all_zero (const void *data, u32 len)
{
  static const u8 zero[256];
  return !memcmp (data, zero, len);
}

static int
target_group (const u8 *name, index_t *group)
{
  u32 len = strnlen ((const char *) name, 128);
  if (!len || len == 128 || !all_zero (name + len, 128 - len))
    return VNET_API_ERROR_INVALID_VALUE;
  u8 *key = 0;
  vec_add (key, name, len);
  uword *id = hash_get_mem (mihomo_main.group_by_name, key);
  vec_free (key);
  if (!id || mihomo_group_get (*id)->selected == INDEX_INVALID)
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  *group = *id;
  return 0;
}

static bool
valid_pattern (domain_key_t *key, u32 len)
{
  u8 *s = key->pattern;
  if (!len || len > 255 || !all_zero (s + len, 256 - len) || key->kind < DOMAIN_EXACT ||
      key->kind > DOMAIN_REGEX)
    return false;
  u32 label = 0;
  bool in_class = false;
  for (u32 i = 0; i < len; i++)
    {
      u8 c = s[i];
      if (c < 32 || c > 126)
	return false;
      if (key->kind == DOMAIN_REGEX)
	{
	  if (c == '\\')
	    {
	      c = s[++i];
	      if (c < 32 || c > 126 || (c >= '0' && c <= '9') ||
		  (((c | 32) >= 'a' && (c | 32) <= 'z') && !strchr ("dDwWsS", c)))
		return false;
	    }
	  else if (c == '[')
	    in_class = true;
	  else if (c == ']')
	    in_class = false;
	  else if (!in_class && c == '(' &&
		   (s[i + 1] == '*' || (s[i + 1] == '?' && s[i + 2] != ':')))
	    return false;
	  continue;
	}
      if (key->kind == DOMAIN_KEYWORD)
	continue;
      if (c == '.')
	{
	  if (!label || s[i - 1] == '-')
	    return false;
	  label = 0;
	}
      else if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || (label && c == '-')) ||
	       ++label > 63)
	return false;
    }
  return key->kind >= DOMAIN_KEYWORD || (label && len <= 253 && s[len - 1] != '-');
}

#ifdef MIHOMO_HAVE_HS
/* A content-addressed table can change order or actions while retaining
   exactly the same pattern set. Translate the existing dense IDs by key. */
static bool
reuse_patterns (domain_table_t *t)
{
  domain_table_t *other;
  vec_foreach (other, domain_tables)
    {
      if (vec_len (other->pattern_ids) != vec_len (t->pattern_ids))
	continue;
      u32 *ids = 0;
      for (u32 j = 0; j < vec_len (other->pattern_ids); j++)
	{
	  domain_key_t *key = &other->keys[other->pattern_ids[j]];
	  u32 id =
	    domain_fib_find_key (t->index, key->kind, key->pattern, strlen ((char *) key->pattern));
	  if (id == ~0)
	    break;
	  vec_add1 (ids, id);
	}
      if (vec_len (ids) == vec_len (t->pattern_ids))
	{
	  vec_free (t->pattern_ids);
	  t->pattern_ids = ids;
	  t->program = other->program;
	  t->program->refs++;
	  return true;
	}
      vec_free (ids);
    }
  return false;
}

static int
compile_patterns (domain_table_t *t, bool regex)
{
  if (hs_valid_platform () != HS_SUCCESS)
    return VNET_API_ERROR_UNSUPPORTED;
  if (reuse_patterns (t))
    return 0;
  char **patterns = 0;
  u32 *flags = 0, *ids = 0;
  size_t *lengths = 0;
  for (u32 i = 0; i < vec_len (t->pattern_ids); i++)
    {
      domain_key_t *key = &t->keys[t->pattern_ids[i]];
      u8 *pattern = 0;
      if (regex && key->kind == DOMAIN_KEYWORD)
	for (u8 *c = key->pattern; *c; c++)
	  pattern = format (pattern, "\\x%02x", *c);
      else
	pattern = format (0, "%s", key->pattern);
      vec_add1 (lengths, vec_len (pattern));
      vec_add1 (pattern, 0);
      vec_add1 (patterns, (char *) pattern);
      vec_add1 (ids, i);
      vec_add1 (flags, HS_FLAG_CASELESS | HS_FLAG_SINGLEMATCH);
    }
  hs_compile_error_t *error = 0;
  hs_database_t *db = 0;
  const char *const *expr = (const char *const *) patterns;
  int rv = regex ?
	     hs_compile_multi (expr, flags, ids, vec_len (ids), HS_MODE_BLOCK, 0, &db, &error) :
	     hs_compile_lit_multi (expr, flags, ids, lengths, vec_len (ids), HS_MODE_BLOCK, 0, &db,
				   &error);
  if (error)
    {
      clib_warning ("domain table %u entry %d: %s", t->id,
		    error->expression < 0 ? -1 : (int) t->pattern_ids[error->expression],
		    error->message);
      hs_free_compile_error (error);
    }
  for (u32 i = 0; i < vec_len (patterns); i++)
    vec_free (patterns[i]);
  vec_free (patterns);
  vec_free (ids);
  vec_free (flags);
  vec_free (lengths);
  if (rv != HS_SUCCESS)
    return VNET_API_ERROR_INVALID_VALUE;
  domain_program_t *program = clib_mem_alloc (sizeof (*program));
  *program = (domain_program_t){ .database = db, .refs = 1 };
  t->program = program;
  vec_validate (program->scratch, vlib_get_n_threads () - 1);
  for (u32 i = 0; i < vec_len (program->scratch); i++)
    {
      hs_scratch_t *scratch = 0;
      if (hs_alloc_scratch (db, &scratch) != HS_SUCCESS)
	return VNET_API_ERROR_NO_MEMORY;
      program->scratch[i] = scratch;
    }
  return 0;
}

/* SINGLEMATCH reports each canonical ID at most once. All current
   actions terminate, so the minimum rank suffices even for overlaps. */
typedef struct
{
  const u32 *rank, *pattern_ids;
  u32 best;
} scan_result_t;

static int
on_match (unsigned id, unsigned long long from, unsigned long long to, unsigned flags, void *ctx)
{
  scan_result_t *result = ctx;
  result->best = clib_min (result->best, result->rank[result->pattern_ids[id]]);
  return 0;
}

static u32
scan_patterns (u32 fi, const u8 *name, u32 len, const u32 *ranks, u32 best)
{
  domain_table_t *t = domain_tables + fi;
  domain_program_t *program = t->program;
  scan_result_t result = { ranks, t->pattern_ids, best };
  if (hs_scan (program->database, (const char *) name, len, 0,
	       program->scratch[vlib_get_thread_index ()], on_match, &result) != HS_SUCCESS)
    return ~0;
  return result.best;
}
#endif

static void
free_table (domain_table_t *t)
{
#ifdef MIHOMO_HAVE_HS
  domain_program_t *program = t->program;
  if (program && !--program->refs)
    {
      for (u32 i = 0; i < vec_len (program->scratch); i++)
	if (program->scratch[i])
	  hs_free_scratch (program->scratch[i]);
      vec_free (program->scratch);
      hs_free_database (program->database);
      clib_mem_free (program);
    }
#endif
  vec_free (t->pattern_ids);
  vec_free (t->keys);
}

static int
prepare_table (domain_table_t *t, domain_key_t *keys, u32 count, index_t **groups)
{
  CLIB_UNUSED (bool regex) = false;
  t->index = domain_fib_index_alloc (count);
  vec_add (t->keys, keys, count);
  for (u32 i = 0; i < count; i++)
    {
      domain_key_t *key = keys + i;
      u32 len = strnlen ((char *) key->pattern, sizeof (key->pattern));
      if (!valid_pattern (key, len))
	return VNET_API_ERROR_INVALID_VALUE;
      index_t group;
      int rv = target_group (key->group, &group);
      if (rv)
	return rv;
      vec_add1 (*groups, group);
      rv = domain_fib_index_add (t->index, key->kind, key->pattern, len);
      if (rv)
	return rv;
      if (key->kind >= DOMAIN_KEYWORD && t->index->keys[i].canonical == i)
	{
	  vec_add1 (t->pattern_ids, i);
	  regex |= key->kind == DOMAIN_REGEX;
	}
    }
  if (!vec_len (t->pattern_ids))
    return 0;
#ifdef MIHOMO_HAVE_HS
  return compile_patterns (t, regex);
#else
  return VNET_API_ERROR_UNSUPPORTED;
#endif
}

/* Keep only API and scanner state alongside the native FIB. Every
   occurrence owns a FIB entry, including duplicates with different actions. */
static void
install_table (domain_table_t *t, index_t *groups)
{
  u32 fi = fib_table_find_or_create_and_lock (FIB_PROTOCOL_DOMAIN, t->id, mihomo_main.source);
  vec_validate_aligned (domain_tables, fi, CLIB_CACHE_LINE_BYTES);
  domain_tables[fi] = *t;
  domain_fib_t *fib = domain_fib_get (fi);
  fib->index = t->index;
#ifdef MIHOMO_HAVE_HS
  if (t->program)
    fib->scan = scan_patterns;
#endif
  uword *seen = 0;
  dpo_id_t *rules = 0;
  for (u32 i = 0; i < vec_len (groups); i++)
    {
      uword *found = hash_get (seen, groups[i]);
      if (!found)
	{
	  dpo_id_t rule = DPO_INVALID;
	  mihomo_rule_key_t key = { .len = MIHOMO_DOMAIN_RULE };
	  mihomo_rule_create (key, groups[i], &rule);
	  hash_set (seen, groups[i], vec_len (rules));
	  vec_add1 (rules, rule);
	}
      u32 target = found ? *found : vec_len (rules) - 1;
      fib_prefix_t prefix = { .fp_proto = FIB_PROTOCOL_DOMAIN, .fp_domain = i };
      fib_table_entry_special_dpo_update (fi, &prefix, mihomo_main.source, FIB_ENTRY_FLAG_EXCLUSIVE,
					  rules + target);
    }
  dpo_id_t *rule;
  vec_foreach (rule, rules)
    dpo_reset (rule);
  vec_free (rules);
  hash_free (seen);
}

int
domain_table_replace (u32 id, domain_key_t *keys, u32 count)
{
  if (!id || count > DOMAIN_LIMIT)
    return VNET_API_ERROR_INVALID_VALUE;
  u32 old = fib_table_find (FIB_PROTOCOL_DOMAIN, id);
  if (old != INDEX_INVALID)
    {
      if (old >= vec_len (domain_tables) || !domain_tables[old].keys)
	return VNET_API_ERROR_RSRC_IN_USE;
      domain_table_t *t = domain_tables + old;
      if (vec_len (t->keys) == count && !memcmp (keys, t->keys, count * sizeof (*keys)))
	return 0;
      if (domain_fib_get (old)->table.ft_total_locks != 1)
	return VNET_API_ERROR_RSRC_IN_USE;
    }
  else if (!count)
    return 0;

  domain_table_t next = { .id = id }, retired = { .id = 0 };
  index_t *groups = 0;
  if (count)
    {
      int rv = prepare_table (&next, keys, count, &groups);
      if (rv)
	{
	  vec_free (groups);
	  domain_fib_index_free (next.index);
	  free_table (&next);
	  return rv;
	}
    }
  vlib_main_t *vm = vlib_get_main ();
  vlib_worker_thread_barrier_sync (vm);
  if (old != INDEX_INVALID)
    {
      retired = domain_tables[old];
      domain_tables[old] = (domain_table_t){ .id = 0 };
      for (u32 i = 0; i < vec_len (retired.keys); i++)
	{
	  fib_prefix_t prefix = { .fp_proto = FIB_PROTOCOL_DOMAIN, .fp_domain = i };
	  fib_table_entry_special_remove (old, &prefix, mihomo_main.source);
	}
      fib_table_unlock (old, FIB_PROTOCOL_DOMAIN, mihomo_main.source);
    }
  if (count)
    install_table (&next, groups);
  vlib_worker_thread_barrier_release (vm);
  vec_free (groups);
  free_table (&retired);
  return 0;
}

static void
free_policy (domain_policy_t *p)
{
  dpo_id_t *rule;
  vec_foreach (rule, p->rules)
    dpo_reset (rule);
  vec_free (p->rules);
  vec_free (p->entries);
  vec_free (p->rank);
  hash_free (p->ip_ranks);
}

static int
prepare_policy (domain_policy_t *p, domain_entry_t *entries, u32 count)
{
  domain_table_t *t = domain_tables + p->table_index;
  vec_validate_init_empty (p->rank, vec_len (t->keys) - 1, ~0);
  vec_add (p->entries, entries, count);
  dpo_id_t invalid = DPO_INVALID;
  vec_validate_init_empty (p->rules, count - 1, invalid);
  p->first_ip = p->fallback = p->first_domain = ~0;
  for (u32 i = 0; i < count; i++)
    {
      domain_entry_t *e = entries + i;
      ip4_address_t address;
      clib_memcpy_fast (&address, e->prefix.address, sizeof (address));
      u32 len = e->prefix.len;
      bool ip = e->kind == DOMAIN_IP || e->kind == DOMAIN_NO_RESOLVE;
      if (!e->kind || e->kind > DOMAIN_MATCH || len > 32 ||
	  (address.as_u32 & ~ip4_main.fib_masks[len]) || (!ip && len))
	return VNET_API_ERROR_INVALID_VALUE;
      if (e->kind <= DOMAIN_REGEX)
	{
	  if (e->domain_index >= vec_len (t->keys) || t->keys[e->domain_index].kind != e->kind ||
	      !all_zero (e->group, sizeof (e->group)))
	    return VNET_API_ERROR_INVALID_VALUE;
	  u32 id = t->index->keys[e->domain_index].canonical;
	  p->rank[id] = clib_min (p->rank[id], i);
	  p->first_domain = clib_min (p->first_domain, i);
	  continue;
	}
      if (e->domain_index)
	return VNET_API_ERROR_INVALID_VALUE;
      index_t group;
      int rv = target_group (e->group, &group);
      if (rv)
	return rv;
      mihomo_rule_key_t key = { .table_id = p->id, .len = MIHOMO_DOMAIN_RULE };
      mihomo_rule_create (key, group, &p->rules[i]);
      if (e->kind == DOMAIN_MATCH)
	p->fallback = clib_min (p->fallback, i);
      else
	{
	  if (e->kind == DOMAIN_IP)
	    p->first_ip = clib_min (p->first_ip, i);
	  u64 prefix = ((u64) len << 32) | address.as_u32;
	  if (!hash_get (p->ip_ranks, prefix))
	    hash_set (p->ip_ranks, prefix, i);
	}
    }
  return p->fallback == ~0 || p->first_domain == ~0 ? VNET_API_ERROR_INVALID_VALUE : 0;
}

/* The control plane projects the ordered IP rules onto the native LPM.
   A skipped no-resolve ancestor can hide a later, more specific rule
   from that projection. Only that continuation needs a successor walk. */
u32
domain_ip_rank (domain_policy_t *p, ip4_address_t address, bool resumed)
{
  u32 lb = ip4_fib_forwarding_lookup (p->fib, &address);
  const dpo_id_t *dpo = load_balance_get_bucket (lb, 0);
  if (dpo->dpoi_type != mihomo_main.rule_type)
    return p->fallback;
  mihomo_rule_key_t key = mihomo_rule_get (dpo->dpoi_index)->key;
  uword *rank = hash_get (p->ip_ranks, ((u64) key.len << 32) | key.address.as_u32);
  if (!rank)
    return p->fallback;
  if (!resumed || *rank >= p->first_ip)
    return clib_min (*rank, p->fallback);
  for (u32 i = p->first_ip; i < p->fallback; i++)
    {
      domain_entry_t *e = p->entries + i;
      if (e->kind != DOMAIN_IP && e->kind != DOMAIN_NO_RESOLVE)
	continue;
      u32 masked = address.as_u32 & ip4_main.fib_masks[e->prefix.len];
      if (!memcmp (&masked, e->prefix.address, sizeof (masked)))
	return i;
    }
  return p->fallback;
}

int
domain_policy_replace (u32 id, u32 table_id, domain_entry_t *entries, u32 count)
{
  if (!id || id == ~0 || count > DOMAIN_LIMIT)
    return VNET_API_ERROR_INVALID_VALUE;
  u32 fib = fib_table_find (FIB_PROTOCOL_IP4, id);
  if (fib == ~0)
    return count ? VNET_API_ERROR_NO_SUCH_FIB : 0;
  domain_policy_t *old = domain_policy_get (fib);
  index_t previous = old ? old - domain_policies : INDEX_INVALID;
  if (count)
    {
      u32 fi = fib_table_find (FIB_PROTOCOL_DOMAIN, table_id);
      if (fi >= vec_len (domain_tables) || !domain_tables[fi].keys)
	return VNET_API_ERROR_NO_SUCH_ENTRY;
      if (old && old->table_index == fi && vec_len (old->entries) == count &&
	  !memcmp (old->entries, entries, count * sizeof (*entries)))
	return 0;
      domain_policy_t next = { .id = id, .fib = fib, .table_index = fi };
      int rv = prepare_policy (&next, entries, count);
      if (rv)
	{
	  free_policy (&next);
	  return rv;
	}
      domain_policy_t *p;
      pool_get_aligned (domain_policies, p, CLIB_CACHE_LINE_BYTES);
      *p = next;
      if (!++generation)
	++generation;
      p->generation = generation;
      fib_table_lock (fi, FIB_PROTOCOL_DOMAIN, mihomo_main.source);
      fib_table_lock (fib, FIB_PROTOCOL_IP4, mihomo_main.source);
      vec_validate (domain_by_fib, fib);
      domain_by_fib[fib] = 1 + (p - domain_policies);
    }
  else if (old)
    domain_by_fib[fib] = 0;
  if (previous != INDEX_INVALID)
    {
      old = pool_elt_at_index (domain_policies, previous);
      fib_table_unlock (old->table_index, FIB_PROTOCOL_DOMAIN, mihomo_main.source);
      free_policy (old);
      pool_put (domain_policies, old);
      fib_table_unlock (fib, FIB_PROTOCOL_IP4, mihomo_main.source);
    }
  return 0;
}
