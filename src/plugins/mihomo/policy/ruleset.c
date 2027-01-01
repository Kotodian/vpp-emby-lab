/* SPDX-License-Identifier: Apache-2.0 */
#include <mihomo/policy/domain.h>
#include <mihomo/flow/fakeip.h>
#include <vlib/api/api.h>
#include <vlib/stats/stats.h>
#include <vnet/dpo/load_balance.h>

#define RULESET_MAX  (1U << 19)
#define RULESET_IDLE 60

enum
{
  KEYS = 1,
  POLICY,
  PREFIXES,
};

/* The API main thread owns staging. Only integer IDs survive an API call.
   The live domain keys and policy rows belong to the native tables. */
typedef struct
{
  u64 charge;
  u32 id, domain_id;
  domain_slot_t *prefixes;
} ruleset_t;

typedef struct
{
  u64 handle, charge, staged;
  u32 client, counts[4];
  f64 expires;
  domain_table_t table;
  domain_policy_t policy;
  domain_slot_t *prefixes;
  uword *seen;
} upload_t;

static ruleset_t *sets;
static upload_t *uploads;
/* Main owns one read cursor per API client. A publication invalidates
   readers of the affected table before they can copy another row. */
static uword *readers;
static uword resident_limit = 64 << 20, peak_limit = 96 << 20;
static u64 resident, staging, peak, failures, reclaimed;
static u32 current_stat, peak_stat, failure_stat, reclaim_stat, staging_stat;

static void
account (void)
{
  peak = clib_max (peak, resident + staging);
  vlib_stats_set_gauge (current_stat, resident + staging);
  vlib_stats_set_gauge (staging_stat, staging);
  vlib_stats_set_gauge (peak_stat, peak);
  vlib_stats_set_gauge (failure_stat, failures);
  vlib_stats_set_gauge (reclaim_stat, reclaimed);
}

static clib_error_t *
ruleset_config (vlib_main_t *vm, unformat_input_t *input)
{
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "resident %U", unformat_memory_size, &resident_limit))
	;
      else if (unformat (input, "peak %U", unformat_memory_size, &peak_limit))
	;
      else
	return clib_error_return (0, "unknown ruleset option %U", format_unformat_error, input);
    }
  if (!resident_limit || peak_limit < resident_limit)
    return clib_error_return (0, "invalid ruleset memory limits");
  return 0;
}

VLIB_CONFIG_FUNCTION (ruleset_config, "mihomo-rules");

static clib_error_t *
ruleset_init (vlib_main_t *vm)
{
  current_stat = vlib_stats_add_gauge ("/mihomo/rules/current-bytes");
  staging_stat = vlib_stats_add_gauge ("/mihomo/rules/staging-bytes");
  peak_stat = vlib_stats_add_gauge ("/mihomo/rules/peak-bytes");
  failure_stat = vlib_stats_add_gauge ("/mihomo/rules/allocation-failures");
  reclaim_stat = vlib_stats_add_gauge ("/mihomo/rules/reclaimed");
  return 0;
}

VLIB_INIT_FUNCTION (ruleset_init);

static ruleset_t *
lookup (u32 id)
{
  ruleset_t *set;
  vec_foreach (set, sets)
    if (set->id == id)
      return set;
  return 0;
}

bool
mihomo_ruleset_active (u32 id)
{
  ruleset_t *set = lookup (id);
  return set && set->charge;
}

static domain_policy_t *
live_policy (ruleset_t *set)
{
  if (!set || !set->domain_id)
    return 0;
  return domain_policy_get (fib_table_find (FIB_PROTOCOL_IP4, set->id));
}

static u32
length (ruleset_t *set, domain_policy_t *p, u8 stream)
{
  if (stream == PREFIXES)
    return set ? vec_len (set->prefixes) : 0;
  if (!p)
    return 0;
  return stream == POLICY ? vec_len (p->entries) : vec_len (domain_tables[p->table_index].groups);
}

int
ruleset_get (vl_api_mihomo_ruleset_get_t *mp, vl_api_mihomo_ruleset_get_reply_t *reply)
{
  ruleset_t *set = lookup (mp->table_id);
  if (!mp->table_id || mp->table_id == ~0 || mp->limit > RULESET_PAGE ||
      (mp->limit && (mp->stream_id < KEYS || mp->stream_id > PREFIXES)))
    return VNET_API_ERROR_INVALID_VALUE;
  if (!mp->stream_id && !mp->offset && !mp->limit)
    hash_set (readers, mp->client_index, mp->table_id);
  else
    {
      uword *table = hash_get (readers, mp->client_index);
      if (!table || *table != mp->table_id)
	return VNET_API_ERROR_RSRC_IN_USE;
    }
  domain_policy_t *p = live_policy (set);
  u32 end = length (set, p, mp->stream_id);
  if (mp->offset > end)
    return VNET_API_ERROR_INVALID_VALUE;
  reply->domain_table_id = set ? set->domain_id : 0;
  reply->domain_count = length (set, p, KEYS);
  reply->policy_count = length (set, p, POLICY);
  reply->fib_count = length (set, p, PREFIXES);
  reply->count = clib_min (mp->limit, end - mp->offset);
  for (u32 i = 0; i < reply->count; i++)
    {
      u32 pos = mp->offset + i;
      vl_api_mihomo_ruleset_entry_t *row = reply->entries + i;
      if (mp->stream_id == KEYS)
	{
	  domain_key_t key;
	  domain_encode_key (domain_tables + p->table_index, pos, &key);
	  row->kind = key.kind;
	  clib_memcpy_fast (row->pattern, key.pattern, sizeof (key.pattern));
	  clib_memcpy_fast (row->group, key.group, sizeof (key.group));
	}
      else
	{
	  domain_entry_t e;
	  domain_encode_entry (mp->stream_id == POLICY ? p->entries + pos : set->prefixes + pos,
			       &e);
	  row->kind = e.kind;
	  row->domain_index = e.domain_index;
	  row->prefix = e.prefix;
	  clib_memcpy_fast (row->group, e.group, sizeof (e.group));
	}
    }
  return 0;
}

static upload_t *
find_upload (u32 client, u64 handle)
{
  u32 index = (u32) handle - 1;
  if (index >= vec_len (uploads) || pool_is_free_index (uploads, index))
    return 0;
  upload_t *u = pool_elt_at_index (uploads, index);
  return u->client == client && u->handle == handle ? u : 0;
}

static void
unpin (upload_t *u)
{
  index_t *group;
  vec_foreach (group, u->table.groups)
    mihomo_group_get (*group)->locks--;
  domain_slot_t *e;
  vec_foreach (e, u->policy.entries)
    if (e->group != INDEX_INVALID)
      mihomo_group_get (e->group)->locks--;
  vec_foreach (e, u->prefixes)
    mihomo_group_get (e->group)->locks--;
}

static void
release (upload_t *u, bool published)
{
  unpin (u);
  if (!published)
    {
      domain_free_table (&u->table);
      domain_free_policy (&u->policy);
      vec_free (u->prefixes);
    }
  hash_free (u->seen);
  staging -= u->staged;
  reclaimed++;
  pool_put (uploads, u);
  account ();
}

static clib_error_t *
ruleset_reap (u32 client)
{
  hash_unset (readers, client);
  upload_t *u;
  pool_foreach (u, uploads)
    if (u->client == client)
      release (u, false);
  return 0;
}

VL_MSG_API_REAPER_FUNCTION (ruleset_reap);

static uword
ruleset_expire (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *frame)
{
  while (1)
    {
      f64 now = vlib_time_now (vm);
      f64 next = now + RULESET_IDLE;
      upload_t *u;
      pool_foreach (u, uploads)
	{
	  if (now >= u->expires)
	    release (u, false);
	  else
	    next = clib_min (next, u->expires);
	}
      if (pool_elts (uploads))
	vlib_process_wait_for_event_or_clock (vm, next - now);
      else
	vlib_process_wait_for_event (vm);
      vlib_process_get_events (vm, 0);
    }
  return 0;
}

VLIB_REGISTER_NODE (ruleset_expiry_node) = {
  .function = ruleset_expire,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "mihomo-ruleset-expiry",
};

/* Charge shared FIB pools by logical occupancy. Reserve the native entry,
   source, child, LB and vector slots up front, then charge variable strings
   and the measured HS database/scratch sizes as they become known. */
static int
check_limits (u64 final, u64 transient)
{
  if (final > resident_limit || resident + staging + transient > peak_limit)
    {
      failures++;
      account ();
      return VNET_API_ERROR_LIMIT_EXCEEDED;
    }
  return 0;
}

int
ruleset_check_budget (u64 replaced, u64 next, u64 temporary)
{
  u64 growth = next > replaced ? next - replaced : 0;
  return check_limits (resident - replaced + next, temporary + growth);
}

/* Each new domain FIB slot can allocate a load balance. The two combined
   counter vectors grow on the stats heap, independently of the rule budget.
   Check before publishing: vec_validate cannot recover from heap exhaustion. */
static bool
domain_counters_fit (u32 previous, u32 count)
{
  if (count <= previous)
    return true;

  u32 last = pool_elts (load_balance_pool) + (count - previous) - 1;
  load_balance_main_t *lbm = &load_balance_main;
  u32 vectors = !!vlib_validate_combined_counter_will_expand (&lbm->lbm_to_counters, last);
  vectors += !!vlib_validate_combined_counter_will_expand (&lbm->lbm_via_counters, last);
  if (!vectors)
    return true;

  /* Allow for vector growth and alignment while old vectors are still live. */
  u64 bytes = (last + 1ULL) * sizeof (vlib_counter_t);
  if (!CLIB_VECTOR_GROW_BY_ONE)
    bytes += bytes / 2;
  clib_mem_usage_t usage;
  clib_mem_get_heap_usage (vlib_stats_get_segment ()->heap, &usage);
  return vectors * vlib_get_thread_main ()->n_vlib_mains * (bytes + 2 * CLIB_CACHE_LINE_BYTES) <=
	 usage.bytes_free;
}

/* FIB slots can be reused during publication. A freshly compiled program
   must coexist with the old one and is already part of the final charge. */
int
ruleset_check_publish (u64 replaced, u64 next, u64 temporary, domain_table_t *old,
		       domain_table_t *table)
{
  if (!domain_counters_fit (old ? domain_slot_count (old) : 0, domain_slot_count (table)))
    {
      failures++;
      account ();
      return VNET_API_ERROR_LIMIT_EXCEEDED;
    }
  u64 program = domain_private_program_bytes (table);
  u64 growth = next > replaced ? next - replaced : 0;
  u64 final = resident - replaced - domain_private_program_bytes (old) + next + program;
  u64 transient = temporary + growth + program;
  int rv = check_limits (final, transient);
  if (!rv)
    peak = clib_max (peak, resident + staging + transient);
  return rv;
}

/* Synchronous compile work is owned by main. It cannot overlap another
   upload callback, but all open uploads and live tables still count. */
int
ruleset_check_workspace (u64 bytes)
{
  int rv = ruleset_check_budget (0, 0, bytes);
  if (!rv && resident + staging + bytes > peak)
    {
      peak = resident + staging + bytes;
      vlib_stats_set_gauge (peak_stat, peak);
    }
  return rv;
}

void
ruleset_account_change (u64 replaced, u64 next)
{
  resident = resident - replaced + next;
  account ();
}

static int
reserve (upload_t *u, u64 bytes, u64 temporary)
{
  ruleset_t *old = lookup (u->policy.id);
  u64 next = u->charge + bytes;
  int rv = ruleset_check_budget (old ? old->charge : 0, next, temporary);
  if (rv)
    return rv;
  staging += temporary;
  u->staged += temporary;
  u->charge = next;
  account ();
  return 0;
}

int
ruleset_begin (vl_api_mihomo_ruleset_begin_t *mp, u64 *handle)
{
  if (!mp->table_id || mp->table_id == ~0 || mp->domain_table_id == ~0 ||
      (mp->domain_count && !mp->policy_count) || !!mp->policy_count != !!mp->domain_table_id ||
      mp->domain_count > RULESET_MAX || mp->policy_count > RULESET_MAX ||
      mp->fib_count > RULESET_MAX)
    return VNET_API_ERROR_INVALID_VALUE;
  ruleset_t *old = lookup (mp->table_id);
  uword *table = hash_get (readers, mp->client_index);
  if (!table || *table != mp->table_id ||
      (old && old->domain_id && mp->policy_count && old->domain_id != mp->domain_table_id))
    return VNET_API_ERROR_RSRC_IN_USE;
  upload_t *u;
  pool_foreach (u, uploads)
    if (u->policy.id == mp->table_id)
      return VNET_API_ERROR_RSRC_IN_USE;
  pool_get_aligned_zero (uploads, u, CLIB_CACHE_LINE_BYTES);
  u->client = mp->client_index;
  u->policy.id = mp->table_id;
  u->table.id = mp->domain_table_id;
  u->table.managed = true;
  u->counts[KEYS] = mp->domain_count;
  u->counts[POLICY] = mp->policy_count;
  u->counts[PREFIXES] = mp->fib_count;
  u->expires = vlib_time_now (vlib_get_main ()) + RULESET_IDLE;
  u64 charge = RULESET_KEY_BYTES * mp->domain_count + RULESET_POLICY_BYTES * mp->policy_count +
	       RULESET_FIB_BYTES * mp->fib_count;
  u64 temp = 1024 + 96ULL * mp->domain_count + 32ULL * mp->policy_count + 80ULL * mp->fib_count;
  /* Reserve both publication bitmaps, including a full withdrawal. */
  temp += (mp->fib_count + (old ? vec_len (old->prefixes) : 0) + 7) / 8;
  if (mp->policy_count)
    {
      charge += RULESET_INDEX_BYTES;
      temp += RULESET_INDEX_BYTES;
    }
  int rv = reserve (u, charge, temp);
  if (rv)
    {
      release (u, false);
      return rv;
    }
  if (mp->policy_count)
    {
      u->table.index = domain_fib_index_alloc (clib_max (1u, mp->domain_count));
      if (mp->domain_count)
	{
	  vec_alloc (u->table.groups, mp->domain_count);
	  vec_alloc (u->table.index->keys, mp->domain_count);
	}
      vec_alloc (u->policy.entries, mp->policy_count);
    }
  if (mp->fib_count)
    vec_alloc (u->prefixes, mp->fib_count);
  if (pool_elts (uploads) == 1)
    vlib_process_signal_event (vlib_get_main (), ruleset_expiry_node.index, 1, 0);
  *handle = u->handle = ((u64) mp->context << 32) | (1 + (u - uploads));
  return 0;
}

static int
append_row (upload_t *u, u8 stream, vl_api_mihomo_ruleset_entry_t *row, ruleset_t *old,
	    domain_policy_t *p, u32 pos, i32 delta)
{
  if (stream == KEYS)
    {
      domain_key_t key;
      index_t group;
      if (row)
	{
	  if (row->domain_index || row->prefix.len || memcmp (row->prefix.address, (u8[4]){}, 4))
	    return VNET_API_ERROR_INVALID_VALUE;
	  key.kind = row->kind;
	  clib_memcpy_fast (key.pattern, row->pattern, sizeof (key.pattern));
	  clib_memcpy_fast (key.group, row->group, sizeof (key.group));
	  int rv = domain_target_group (key.group, &group);
	  if (rv)
	    return rv;
	}
      else
	{
	  domain_table_t *t = domain_tables + p->table_index;
	  domain_encode_key (t, pos, &key);
	  group = t->groups[pos];
	}
      int rv = domain_add_key (&u->table, &key, group);
      if (!rv)
	mihomo_group_get (group)->locks++;
      return rv;
    }

  domain_slot_t slot;
  if (row)
    {
      static const u8 zero[256];
      if (memcmp (row->pattern, zero, sizeof (zero)))
	return VNET_API_ERROR_INVALID_VALUE;
      domain_entry_t e = { .kind = row->kind,
			   .domain_index = row->domain_index,
			   .prefix = row->prefix };
      clib_memcpy_fast (e.group, row->group, sizeof (e.group));
      int rv = domain_decode_entry (&slot, &e);
      if (rv)
	return rv;
    }
  else
    {
      slot = stream == POLICY ? p->entries[pos] : old->prefixes[pos];
      if (slot.kind <= DOMAIN_REGEX)
	{
	  i64 id = (i64) slot.domain_index + delta;
	  if (id < 0 || id >= u->counts[KEYS])
	    return VNET_API_ERROR_INVALID_VALUE;
	  slot.domain_index = id;
	}
    }
  if (stream == PREFIXES)
    {
      u64 prefix = ((u64) slot.len << 32) | slot.address.as_u32;
      if (slot.kind != DOMAIN_IP || slot.group == INDEX_INVALID || hash_get (u->seen, prefix))
	return VNET_API_ERROR_INVALID_VALUE;
      hash_set (u->seen, prefix, vec_len (u->prefixes));
      vec_add1 (u->prefixes, slot);
    }
  else
    vec_add1 (u->policy.entries, slot);
  if (slot.group != INDEX_INVALID)
    mihomo_group_get (slot.group)->locks++;
  return 0;
}

int
ruleset_append (vl_api_mihomo_ruleset_append_t *mp)
{
  upload_t *u = find_upload (mp->client_index, mp->handle);
  if (!u)
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  ruleset_t *old = lookup (u->policy.id);
  domain_policy_t *p = live_policy (old);
  u8 stream = mp->stream_id;
  u32 size = length (old, p, stream);
  u32 offset = stream == KEYS	? vec_len (u->table.groups) :
	       stream == POLICY ? vec_len (u->policy.entries) :
				  vec_len (u->prefixes);
  int rv = VNET_API_ERROR_INVALID_VALUE;
  if (stream < KEYS || stream > PREFIXES || mp->count > RULESET_PAGE ||
      vl_msg_api_get_msg_length (mp) != sizeof (*mp) + mp->count * sizeof (*mp->entries) ||
      (!mp->copy_count && !mp->count) || offset != mp->offset || mp->copy_offset > size ||
      mp->copy_count > size - mp->copy_offset ||
      mp->copy_count + mp->count > u->counts[stream] - offset ||
      (mp->domain_index_delta && stream != POLICY))
    goto fail;
  u64 bytes = u->table.index ? vec_max_len (u->table.index->strings) : 0;
  u64 extra = 0;
  for (u32 i = 0; i < mp->copy_count + mp->count; i++)
    {
      vl_api_mihomo_ruleset_entry_t *row =
	i < mp->copy_count ? 0 : mp->entries + (i - mp->copy_count);
      rv = append_row (u, stream, row, old, p, mp->copy_offset + i, mp->domain_index_delta);
      if (rv)
	goto fail;
      if (stream == POLICY)
	extra += domain_slot_charge (vec_end (u->policy.entries) - 1);
      if (stream == KEYS && (i & 255) == 255)
	{
	  u64 used = vec_max_len (u->table.index->strings);
	  rv = reserve (u, used - bytes, used - bytes);
	  if (rv)
	    goto fail;
	  bytes = used;
	}
    }
  if (stream == KEYS)
    extra += vec_max_len (u->table.index->strings) - bytes;
  rv = reserve (u, extra, extra);
  if (rv)
    goto fail;
  u->expires = vlib_time_now (vlib_get_main ()) + RULESET_IDLE;
  return 0;
fail:
  release (u, false);
  return rv;
}

static bool
same_rows (domain_slot_t *a, domain_slot_t *b)
{
  return vec_len (a) == vec_len (b) && (!vec_len (a) || !memcmp (a, b, vec_bytes (a)));
}

static bool
unchanged (upload_t *u, ruleset_t *old)
{
  if (!same_rows (u->prefixes, old ? old->prefixes : 0))
    return false;
  domain_policy_t *p = live_policy (old);
  if (!p || !u->table.index)
    return !p && !u->table.index;
  domain_table_t *t = domain_tables + p->table_index;
  domain_fib_index_t *a = t->index, *b = u->table.index;
  if (!t->groups || !u->table.groups)
    return !t->groups && !u->table.groups && same_rows (p->entries, u->policy.entries);
  return same_rows (p->entries, u->policy.entries) &&
	 vec_len (t->groups) == vec_len (u->table.groups) &&
	 !memcmp (t->groups, u->table.groups, vec_bytes (t->groups)) &&
	 !memcmp (a->keys, b->keys, vec_bytes (a->keys)) &&
	 vec_len (a->strings) == vec_len (b->strings) &&
	 !memcmp (a->strings, b->strings, vec_bytes (a->strings));
}

/* A managed policy owns its table. Assign one dense route per group in
   occurrence order and compile it into each validated row, including copies.
   Duplicate names may select different groups, so use the original key ID. */
static int
prepare_routes (upload_t *u)
{
  domain_table_t *t = &u->table;
  uword *slots = 0;
  for (u32 i = 0; i < vec_len (t->groups); i++)
    {
      index_t group = t->groups[i];
      if (hash_get (slots, group))
	continue;
      hash_set (slots, group, vec_len (t->index->slot_keys));
      vec_add1 (t->index->slot_keys, i);
    }
  domain_slot_t *e;
  vec_foreach (e, u->policy.entries)
    if (e->kind <= DOMAIN_REGEX)
      e->fib_slot = *hash_get (slots, t->groups[e->domain_index]);
  hash_free (slots);
  return reserve (u, RULESET_ROUTE_BYTES * domain_slot_count (t), 0);
}

static int
prepare (upload_t *u, ruleset_t *old)
{
  domain_policy_t *p = &u->policy;
  if (vec_len (u->table.groups) != u->counts[KEYS] || vec_len (p->entries) != u->counts[POLICY] ||
      vec_len (u->prefixes) != u->counts[PREFIXES])
    return VNET_API_ERROR_INVALID_VALUE;
  p->fib = fib_table_find (FIB_PROTOCOL_IP4, p->id);
  if (p->fib == INDEX_INVALID)
    return VNET_API_ERROR_NO_SUCH_FIB;
  if (!old || !old->charge)
    {
      hash_pair_t *pair;
      hash_foreach_pair (pair, mihomo_main.rule_by_key, ({
			   if (mihomo_rule_get (pair->value[0])->key.table_id == p->id)
			     return VNET_API_ERROR_RSRC_IN_USE;
			 }));
      if (domain_policy_get (p->fib))
	return VNET_API_ERROR_RSRC_IN_USE;
    }
  domain_slot_t *e;
  vec_foreach (e, u->prefixes)
    if (mihomo_fakeip_conflict (p->fib, e->address, e->len))
      return VNET_API_ERROR_RSRC_IN_USE;
  if (!u->table.index)
    return 0;
  if ((!old || !old->domain_id) &&
      fib_table_find (FIB_PROTOCOL_DOMAIN, u->table.id) != INDEX_INVALID)
    return VNET_API_ERROR_RSRC_IN_USE;
  int rv = domain_prepare_policy (p, &u->table);
  if (!rv)
    rv = prepare_routes (u);
  return rv ? rv : domain_compile (&u->table);
}

/* Compare the two projections on main before stopping workers. The upload
   hash maps each unique prefix to its row, independent of row order. */
static void
publish (upload_t *u, ruleset_t *set, u64 removed, u64 added)
{
  u32 n_old = vec_len (set->prefixes), n_new = vec_len (u->prefixes);
  uword *deletes = 0, *updates = 0;
  if (n_new)
    updates = clib_bitmap_set_region (updates, 0, 1, n_new);
  for (u32 i = 0; i < n_old; i++)
    {
      domain_slot_t *e = set->prefixes + i;
      uword *row = hash_get (u->seen, ((u64) e->len << 32) | e->address.as_u32);
      if (!row)
	deletes = clib_bitmap_set (deletes, i, 1);
      else if (u->prefixes[*row].group == e->group)
	clib_bitmap_set_no_check (updates, *row, 0);
    }
  vlib_main_t *vm = vlib_get_main ();
  domain_table_t retired = {};
  vlib_worker_thread_barrier_sync (vm);
  /* The last old prefix may be the last reference to this IPv4 FIB. */
  fib_table_lock (u->policy.fib, FIB_PROTOCOL_IP4, mihomo_main.source);
  uword i;
  clib_bitmap_foreach (i, deletes)
    {
      domain_slot_t *e = set->prefixes + i;
      mihomo_rule_key_t key = { set->id, e->address, e->len };
      int rv = mihomo_fib_rule_add_del (false, key, 0);
      ASSERT (!rv);
    }
  clib_bitmap_foreach (i, updates)
    {
      domain_slot_t *e = u->prefixes + i;
      mihomo_rule_key_t key = { set->id, e->address, e->len };
      int rv = mihomo_fib_rule_add_del (true, key, mihomo_group_get (e->group)->name);
      ASSERT (!rv);
    }
  if (!u->table.index)
    u->table.id = set->domain_id;
  domain_publish (&u->table, &u->policy, &retired);
  fib_table_unlock (u->policy.fib, FIB_PROTOCOL_IP4, mihomo_main.source);
  vlib_worker_thread_barrier_release (vm);
  domain_free_table (&retired);
  clib_bitmap_free (deletes);
  clib_bitmap_free (updates);
  vec_free (set->prefixes);
  resident = resident - removed + added;
  set->charge = u->charge;
  set->prefixes = u->prefixes;
  set->domain_id = u->table.index ? u->table.id : 0;
  hash_pair_t *reader;
  hash_foreach_pair (reader, readers, ({
		       if (reader->value[0] == set->id)
			 reader->value[0] = 0;
		     }));
  if (!set->charge)
    vec_del1 (sets, set - sets);
}

int
ruleset_finish (u32 client, u64 handle, bool commit)
{
  upload_t *u = find_upload (client, handle);
  if (!u)
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  int rv = 0;
  bool published = false;
  if (commit)
    {
      ruleset_t *old = lookup (u->policy.id);
      rv = prepare (u, old);
      if (!rv && !unchanged (u, old))
	{
	  /* Another table may have committed since our last append. */
	  domain_policy_t *p = live_policy (old);
	  domain_table_t *prior = p ? domain_tables + p->table_index : 0;
	  u64 charge = old ? old->charge : 0;
	  u64 removed = charge + domain_private_program_bytes (prior);
	  u64 bytes = domain_private_program_bytes (&u->table);
	  rv = ruleset_check_publish (charge, u->charge, 0, prior, &u->table);
	  if (!rv)
	    {
	      if (!old)
		{
		  vec_add2 (sets, old, 1);
		  *old = (ruleset_t){ .id = u->policy.id };
		}
	      publish (u, old, removed, u->charge + bytes);
	      published = true;
	    }
	}
    }
  release (u, published);
  return rv;
}
