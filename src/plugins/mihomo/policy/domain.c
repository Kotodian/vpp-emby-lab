/* SPDX-License-Identifier: Apache-2.0 */
#include <mihomo/policy/domain.h>
#include <mihomo/flow/fakeip.h>
#include <vnet/dpo/load_balance.h>
#include <vnet/fib/ip4_fib.h>
#include <vnet/ip/ip.h>
#ifdef MIHOMO_HAVE_HS
#include <hs/hs.h>
#endif

domain_table_t *domain_tables;
domain_policy_t *domain_policies;
u32 *domain_by_fib;

static inline bool
all_zero (const void *data, u32 len)
{
  static const u8 zero[256];
  return !memcmp (data, zero, len);
}

int
domain_target_group (const u8 *name, index_t *group)
{
  u32 len = strnlen ((const char *) name, 128);
  if (!len || len == 128 || !all_zero (name + len, 128 - len))
    return VNET_API_ERROR_INVALID_VALUE;
  index_t id = mihomo_group_by_name (name);
  if (id == INDEX_INVALID || mihomo_group_get (id)->selected == INDEX_INVALID)
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  *group = id;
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
	  domain_fib_key_t *key = &other->index->keys[other->pattern_ids[j]];
	  u32 id = domain_fib_find_key (t->index, key->kind, other->index->strings + key->offset,
					key->length);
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
  /* The FIB already owns NUL-terminated input. Only a keyword mixed
     with regex needs an escaped copy. Build one bounded arena for all
     inputs before handing any pointers to Hyperscan. */
  u32 count = vec_len (t->pattern_ids);
  u64 escaped = 0;
  if (regex)
    for (u32 i = 0; i < count; i++)
      {
	const domain_fib_key_t *key = &t->index->keys[t->pattern_ids[i]];
	if (key->kind == DOMAIN_KEYWORD)
	  escaped += 4 * key->length + 1;
      }
  u64 staged = t->managed ? 0 :
			    RULESET_INDEX_BYTES + 96ULL * vec_len (t->groups) +
			      vec_max_len (t->index->strings);
  u64 arrays = count * (sizeof (const char *) + 2 * sizeof (u32) + (regex ? 0 : sizeof (size_t)));
  if (ruleset_check_workspace (staged + arrays + escaped))
    return VNET_API_ERROR_LIMIT_EXCEEDED;
  const char **expr = clib_mem_alloc (arrays + escaped);
  u32 *flags = (u32 *) (expr + count);
  u32 *ids = flags + count;
  size_t *lengths = (size_t *) (ids + count);
  char *dst = (char *) expr + arrays;
  static const char hex[] = "0123456789abcdef";
  for (u32 i = 0; i < count; i++)
    {
      const domain_fib_key_t *key = &t->index->keys[t->pattern_ids[i]];
      const u8 *literal = t->index->strings + key->offset;
      expr[i] = (const char *) literal;
      if (!regex)
	lengths[i] = key->length;
      else if (key->kind == DOMAIN_KEYWORD)
	{
	  expr[i] = dst;
	  for (u32 j = 0; j < key->length; j++)
	    {
	      *dst++ = '\\';
	      *dst++ = 'x';
	      *dst++ = hex[literal[j] >> 4];
	      *dst++ = hex[literal[j] & 15];
	    }
	  *dst++ = 0;
	}
      ids[i] = i;
      flags[i] = HS_FLAG_CASELESS | HS_FLAG_SINGLEMATCH;
    }
  hs_compile_error_t *error = 0;
  hs_database_t *db = 0;
  int rv = regex ?
	     hs_compile_multi (expr, flags, ids, count, HS_MODE_BLOCK, 0, &db, &error) :
	     hs_compile_lit_multi (expr, flags, ids, lengths, count, HS_MODE_BLOCK, 0, &db, &error);
  if (error)
    {
      clib_warning ("domain table %u entry %d: %s", t->id,
		    error->expression < 0 ? -1 : (int) t->pattern_ids[error->expression],
		    error->message);
      hs_free_compile_error (error);
    }
  clib_mem_free (expr);
  if (rv != HS_SUCCESS)
    return VNET_API_ERROR_INVALID_VALUE;

  size_t db_bytes;
  if (hs_database_size (db, &db_bytes) != HS_SUCCESS)
    {
      hs_free_database (db);
      return VNET_API_ERROR_INVALID_VALUE;
    }
  /* Compiler internals are private to libhs. Account for the overlap
     of its output with our inputs and size one scratch before cloning. */
  if (ruleset_check_workspace (staged + arrays + escaped + db_bytes))
    {
      hs_free_database (db);
      return VNET_API_ERROR_LIMIT_EXCEEDED;
    }
  u32 threads = vlib_get_n_threads ();
  domain_program_t *program = clib_mem_alloc (sizeof (*program));
  *program = (domain_program_t){ .database = db, .refs = 1 };
  t->program = program;
  vec_validate (program->scratch, threads - 1);
  hs_scratch_t *first = 0;
  if (hs_alloc_scratch (db, &first) != HS_SUCCESS)
    return VNET_API_ERROR_NO_MEMORY;
  program->scratch[0] = first;
  size_t scratch_bytes;
  if (hs_scratch_size (first, &scratch_bytes) != HS_SUCCESS)
    return VNET_API_ERROR_INVALID_VALUE;
  program->bytes =
    db_bytes + threads * scratch_bytes + sizeof (*program) + vec_mem_size (program->scratch);
  if (ruleset_check_workspace (staged + program->bytes))
    return VNET_API_ERROR_LIMIT_EXCEEDED;
  for (u32 i = 1; i < threads; i++)
    {
      hs_scratch_t *scratch = 0;
      if (hs_clone_scratch (first, &scratch) != HS_SUCCESS)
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

void
domain_free_table (domain_table_t *t)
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
  vec_free (t->groups);
  domain_fib_index_free (t->index);
}

void
domain_encode_key (domain_table_t *t, u32 i, domain_key_t *key)
{
  domain_fib_key_t *k = t->index->keys + i;
  u8 *name = mihomo_group_get (t->groups[i])->name;
  *key = (domain_key_t){ .kind = k->kind };
  clib_memcpy_fast (key->pattern, t->index->strings + k->offset, k->length);
  clib_memcpy_fast (key->group, name, vec_len (name));
}

int
domain_add_key (domain_table_t *t, domain_key_t *key, index_t group)
{
  u32 len = strnlen ((char *) key->pattern, sizeof (key->pattern));
  if (!valid_pattern (key, len))
    return VNET_API_ERROR_INVALID_VALUE;
  int rv = domain_fib_index_add (t->index, key->kind, key->pattern, len);
  if (rv)
    return rv;
  u32 i = vec_len (t->groups);
  vec_add1 (t->groups, group);
  if (key->kind >= DOMAIN_KEYWORD && t->index->keys[i].canonical == i)
    vec_add1 (t->pattern_ids, i);
  return 0;
}

int
domain_compile (domain_table_t *t)
{
  if (!vec_len (t->pattern_ids))
    return 0;
#ifdef MIHOMO_HAVE_HS
  u32 *id;
  vec_foreach (id, t->pattern_ids)
    if (t->index->keys[*id].kind == DOMAIN_REGEX)
      return compile_patterns (t, true);
  return compile_patterns (t, false);
#else
  return VNET_API_ERROR_UNSUPPORTED;
#endif
}

static index_t
slot_group (const domain_table_t *t, u32 slot)
{
  return t->groups[t->managed ? t->index->slot_keys[slot] : slot];
}

static u32
publish_table (domain_table_t *t, domain_table_t *retired)
{
  u32 fi = fib_table_find (FIB_PROTOCOL_DOMAIN, t->id);
  if (fi == INDEX_INVALID)
    {
      fi = fib_table_find_or_create_and_lock (FIB_PROTOCOL_DOMAIN, t->id, mihomo_main.source);
      vec_validate_aligned (domain_tables, fi, CLIB_CACHE_LINE_BYTES);
    }
  *retired = domain_tables[fi];
  u32 count = domain_slot_count (t), previous = domain_slot_count (retired);
  domain_fib_reserve (fi, count);
  domain_fib_t *fib = domain_fib_get (fi);
  domain_tables[fi] = *t;
  fib->index = t->index;
#ifdef MIHOMO_HAVE_HS
  fib->scan = t->program ? scan_patterns : 0;
#endif
  if (t->index && count == previous)
    {
      u32 i = 0;
      while (i < count && slot_group (t, i) == slot_group (retired, i))
	i++;
      if (i == count)
	return fi;
    }
  uword *seen = 0;
  dpo_id_t *rules = 0;
  /* Keep a reference across slot changes so repeated one-row appends
     continue to share a path-list with earlier rows for the same group. */
  for (u32 i = 0; count && i < previous; i++)
    {
      index_t group = slot_group (retired, i);
      if (hash_get (seen, group))
	continue;
      dpo_id_t rule = DPO_INVALID;
      dpo_copy (&rule, domain_fib_forwarding_lookup (fi, i));
      hash_set (seen, group, vec_len (rules));
      vec_add1 (rules, rule);
    }
  for (u32 i = 0; i < count; i++)
    {
      index_t group = slot_group (t, i);
      if (i < previous && slot_group (retired, i) == group)
	continue;
      uword *found = hash_get (seen, group);
      if (!found)
	{
	  dpo_id_t rule = DPO_INVALID;
	  mihomo_rule_key_t key = { .len = MIHOMO_DOMAIN_RULE };
	  mihomo_rule_create (key, group, &rule);
	  hash_set (seen, group, vec_len (rules));
	  vec_add1 (rules, rule);
	}
      u32 target = found ? *found : vec_len (rules) - 1;
      fib_prefix_t prefix = { .fp_proto = FIB_PROTOCOL_DOMAIN, .fp_domain = i };
      fib_table_entry_special_dpo_update (fi, &prefix, mihomo_main.source, FIB_ENTRY_FLAG_EXCLUSIVE,
					  rules + target);
    }
  for (u32 i = count; i < previous; i++)
    {
      fib_prefix_t prefix = { .fp_proto = FIB_PROTOCOL_DOMAIN, .fp_domain = i };
      fib_table_entry_special_remove (fi, &prefix, mihomo_main.source);
    }
  dpo_id_t *rule;
  vec_foreach (rule, rules)
    dpo_reset (rule);
  vec_free (rules);
  hash_free (seen);
  if (!t->index)
    {
      domain_tables[fi] = (domain_table_t){ .id = 0 };
      fib_table_unlock (fi, FIB_PROTOCOL_DOMAIN, mihomo_main.source);
    }
  return fi;
}

int
domain_table_replace (u32 id, domain_key_t *keys, u32 count)
{
  if (!id || id == ~0 || count > DOMAIN_LIMIT)
    return VNET_API_ERROR_INVALID_VALUE;
  u32 old = fib_table_find (FIB_PROTOCOL_DOMAIN, id);
  if (old != INDEX_INVALID)
    {
      if (old >= vec_len (domain_tables) || !domain_tables[old].groups ||
	  domain_tables[old].managed)
	return VNET_API_ERROR_RSRC_IN_USE;
      domain_table_t *t = domain_tables + old;
      if (vec_len (t->groups) == count)
	{
	  u32 i;
	  for (i = 0; i < count; i++)
	    {
	      domain_key_t key;
	      domain_encode_key (t, i, &key);
	      if (memcmp (&key, keys + i, sizeof (key)))
		break;
	    }
	  if (i == count)
	    return 0;
	}
      if (domain_fib_get (old)->table.ft_total_locks != 1)
	return VNET_API_ERROR_RSRC_IN_USE;
    }
  else if (!count)
    return 0;

  domain_table_t *prior = old == INDEX_INVALID ? 0 : domain_tables + old;
  domain_table_t next = { .id = id, .charge = count * RULESET_DOMAIN_BYTES };
  u64 replaced = prior ? prior->charge : 0;
  if (count)
    next.charge += RULESET_INDEX_BYTES;
  if (ruleset_check_budget (replaced, next.charge, count * 96ULL))
    return VNET_API_ERROR_LIMIT_EXCEEDED;
  if (count)
    {
      next.index = domain_fib_index_alloc (count);
      int rv = 0;
      for (u32 i = 0; !rv && i < count; i++)
	{
	  index_t group;
	  rv = domain_target_group (keys[i].group, &group);
	  if (!rv)
	    rv = domain_add_key (&next, keys + i, group);
	}
      if (!rv)
	rv = domain_compile (&next);
      next.charge += vec_max_len (next.index->strings);
      if (!rv)
	rv = ruleset_check_publish (
	  replaced, next.charge,
	  count * 96ULL + vec_max_len (next.index->strings) + RULESET_INDEX_BYTES, prior, &next);
      if (rv)
	{
	  domain_free_table (&next);
	  return rv;
	}
    }
  vlib_main_t *vm = vlib_get_main ();
  vlib_worker_thread_barrier_sync (vm);
  ruleset_account_change (replaced + domain_private_program_bytes (prior),
			  next.charge + domain_private_program_bytes (&next));
  domain_table_t retired;
  publish_table (&next, &retired);
  vlib_worker_thread_barrier_release (vm);
  domain_free_table (&retired);
  return 0;
}

void
domain_free_policy (domain_policy_t *p)
{
  dpo_id_t *rule;
  vec_foreach (rule, p->rules)
    dpo_reset (rule);
  vec_free (p->rules);
  vec_free (p->entries);
  vec_free (p->rank);
  hash_free (p->ip_ranks);
  vec_free (p->ends);
  vec_free (p->roots);
  vec_free (p->nested);
  vec_free (p->ranges);
}

void
domain_encode_entry (domain_slot_t *slot, domain_entry_t *entry)
{
  *entry = (domain_entry_t){ .kind = slot->kind, .domain_index = slot->domain_index };
  if (slot->kind <= DOMAIN_REGEX)
    return;
  entry->prefix.len = slot->len;
  clib_memcpy_fast (entry->prefix.address, &slot->address, sizeof (slot->address));
  if (slot->group != INDEX_INVALID)
    {
      u8 *name = mihomo_group_get (slot->group)->name;
      clib_memcpy_fast (entry->group, name, vec_len (name));
    }
}

int
domain_decode_entry (domain_slot_t *slot, domain_entry_t *e)
{
  *slot = (domain_slot_t){
    .group = INDEX_INVALID, .kind = e->kind, .len = e->prefix.len, .domain_index = e->domain_index
  };
  clib_memcpy_fast (&slot->address, e->prefix.address, sizeof (slot->address));
  bool ip = e->kind == DOMAIN_IP || e->kind == DOMAIN_NO_RESOLVE;
  if (!e->kind || e->kind > DOMAIN_IP_SET || slot->len > 32 ||
      (slot->address.as_u32 & ~ip4_main.fib_masks[slot->len]) || (!ip && slot->len))
    return VNET_API_ERROR_INVALID_VALUE;
  if (e->kind <= DOMAIN_REGEX)
    {
      slot->fib_slot = e->domain_index;
      return all_zero (e->group, sizeof (e->group)) ? 0 : VNET_API_ERROR_INVALID_VALUE;
    }
  if (e->kind <= DOMAIN_MATCH && e->domain_index)
    return VNET_API_ERROR_INVALID_VALUE;
  if (all_zero (e->group, sizeof (e->group)))
    return 0;
  return domain_target_group (e->group, &slot->group);
}

int
domain_prepare_policy (domain_policy_t *p, domain_table_t *t)
{
  if (vec_len (t->groups))
    vec_validate_init_empty (p->rank, vec_len (t->groups) - 1, ~0);
  p->first_ip = p->fallback = p->first_domain = ~0;
  p->first_suffix = p->first_pattern = ~0;
  domain_slot_t *slot;
  vec_foreach (slot, p->entries)
    if (slot->kind > DOMAIN_MATCH)
      return domain_prepare_logic (p, t);
  for (u32 i = 0; i < vec_len (p->entries); i++)
    {
      domain_slot_t *e = p->entries + i;
      if (e->kind > DOMAIN_REGEX && e->group == INDEX_INVALID)
	return VNET_API_ERROR_INVALID_VALUE;
      if (e->kind <= DOMAIN_REGEX)
	{
	  if (e->domain_index >= vec_len (t->groups) ||
	      t->index->keys[e->domain_index].kind != e->kind)
	    return VNET_API_ERROR_INVALID_VALUE;
	  u32 id = t->index->keys[e->domain_index].canonical;
	  domain_rank_terminal (p, id, i);
	  p->first_domain = clib_min (p->first_domain, i);
	}
      else if (e->kind == DOMAIN_MATCH)
	p->fallback = clib_min (p->fallback, i);
      else
	{
	  if (e->kind == DOMAIN_IP)
	    p->first_ip = clib_min (p->first_ip, i);
	  u64 prefix = ((u64) e->len << 32) | e->address.as_u32;
	  if (!hash_get (p->ip_ranks, prefix))
	    hash_set (p->ip_ranks, prefix, i);
	  /* Store the first eligible occurrence after DNS separately. */
	  if (i >= p->first_ip && !hash_get (p->ip_ranks, prefix | (1ULL << 40)))
	    hash_set (p->ip_ranks, prefix | (1ULL << 40), i);
	}
    }
  if (p->fallback == ~0 || p->first_domain == ~0)
    return VNET_API_ERROR_INVALID_VALUE;
  dpo_id_t invalid = DPO_INVALID;
  vec_validate_init_empty (p->rules, vec_len (p->entries) - 1, invalid);
  return 0;
}

u32
domain_ip_rank (domain_policy_t *p, ip4_address_t address, bool resumed)
{
  u32 lb = ip4_fib_forwarding_lookup (p->fib, &address);
  const dpo_id_t *dpo = load_balance_get_bucket (lb, 0);
  if (dpo->dpoi_type != mihomo_main.rule_type)
    return p->fallback;
  mihomo_rule_key_t key = mihomo_rule_get (dpo->dpoi_index)->key;
  uword *rank = hash_get (p->ip_ranks, ((u64) key.len << 32) | key.address.as_u32);
  if (rank && (!resumed || *rank >= p->first_ip))
    return clib_min (*rank, p->fallback);
  /* Independently managed FIB prefixes and skipped no-resolve entries
     can hide eligible policy prefixes. Probe only matching ancestors. */
  u32 best = p->fallback;
  u64 resumed_bit = resumed ? (1ULL << 40) : 0;
  for (u32 len = 0; len <= key.len; len++)
    {
      u64 prefix = resumed_bit | ((u64) len << 32) | (address.as_u32 & ip4_main.fib_masks[len]);
      rank = hash_get (p->ip_ranks, prefix);
      if (rank)
	best = clib_min (best, *rank);
    }
  return best;
}

void
domain_publish (domain_table_t *t, domain_policy_t *next, domain_table_t *retired)
{
  u32 fib = next->fib;
  domain_policy_t *old = domain_policy_get (fib);
  index_t previous = old ? old - domain_policies : INDEX_INVALID;
  if (old || next->entries)
    mihomo_policy_invalidate (fib);
  if (next->entries)
    {
      if (t)
	next->table_index = publish_table (t, retired);
      for (u32 i = 0; i < vec_len (next->entries); i++)
	if (next->entries[i].group != INDEX_INVALID)
	  {
	    if (old && i < vec_len (old->entries) && old->entries[i].group != INDEX_INVALID &&
		old->entries[i].group == next->entries[i].group)
	      {
		dpo_copy (&next->rules[i], &old->rules[i]);
		continue;
	      }
	    mihomo_rule_key_t key = { .table_id = next->id, .len = MIHOMO_DOMAIN_RULE };
	    mihomo_rule_create (key, next->entries[i].group, &next->rules[i]);
	  }
      domain_policy_t *p;
      pool_get_aligned (domain_policies, p, CLIB_CACHE_LINE_BYTES);
      *p = *next;
      fib_table_lock (p->table_index, FIB_PROTOCOL_DOMAIN, mihomo_main.source);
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
      domain_free_policy (old);
      pool_put (domain_policies, old);
      fib_table_unlock (fib, FIB_PROTOCOL_IP4, mihomo_main.source);
    }
  if (t && !next->entries && t->id)
    publish_table (t, retired);
}

int
domain_policy_replace (u32 id, u32 table_id, domain_entry_t *entries, u32 count)
{
  if (!id || id == ~0 || count > DOMAIN_LIMIT)
    return VNET_API_ERROR_INVALID_VALUE;
  if (mihomo_ruleset_active (id))
    return VNET_API_ERROR_RSRC_IN_USE;
  u32 fib = fib_table_find (FIB_PROTOCOL_IP4, id);
  if (fib == ~0)
    return count ? VNET_API_ERROR_NO_SUCH_FIB : 0;
  domain_policy_t *old = domain_policy_get (fib);
  u64 replaced = old ? old->charge : 0;
  domain_policy_t next = { .id = id, .fib = fib, .charge = count * RULESET_POLICY_BYTES };
  if (count)
    {
      u32 fi = fib_table_find (FIB_PROTOCOL_DOMAIN, table_id);
      if (fi >= vec_len (domain_tables) || !domain_tables[fi].groups || domain_tables[fi].managed)
	return VNET_API_ERROR_NO_SUCH_ENTRY;
      next.table_index = fi;
      int rv = ruleset_check_budget (replaced, next.charge, next.charge);
      if (rv)
	return rv;
      vec_validate (next.entries, count - 1);
      for (u32 i = 0; !rv && i < count; i++)
	{
	  rv = domain_decode_entry (&next.entries[i], &entries[i]);
	  if (!rv)
	    next.charge += domain_slot_charge (&next.entries[i]);
	}
      if (!rv)
	rv = ruleset_check_budget (replaced, next.charge, next.charge);
      if (!rv && old && old->table_index == fi && vec_len (old->entries) == count &&
	  !memcmp (old->entries, next.entries, vec_bytes (next.entries)))
	{
	  vec_free (next.entries);
	  return 0;
	}
      if (!rv)
	rv = domain_prepare_policy (&next, domain_tables + fi);
      if (rv)
	{
	  domain_free_policy (&next);
	  return rv;
	}
    }
  ruleset_account_change (replaced, next.charge);
  domain_publish (0, &next, 0);
  return 0;
}
