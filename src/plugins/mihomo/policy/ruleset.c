/* SPDX-License-Identifier: Apache-2.0 */
#include <mihomo/policy/domain.h>
#include <mihomo/flow/fakeip.h>
#include <vlib/api/api.h>
#include <vlib/stats/stats.h>

#define RULESET_MAX  (1U << 18)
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
  u64 generation, charge;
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
static u64 serial;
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
  if (mp->generation && (!set || set->generation != mp->generation))
    return VNET_API_ERROR_RSRC_IN_USE;
  domain_policy_t *p = live_policy (set);
  u32 end = length (set, p, mp->stream_id);
  if (mp->offset > end)
    return VNET_API_ERROR_INVALID_VALUE;
  reply->generation = set ? set->generation : 0;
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
  upload_t *u;
  pool_foreach (u, uploads)
    if (u->client == client && u->handle == handle)
      return u;
  return 0;
}

static void
unpin (upload_t *u)
{
  index_t *group;
  vec_foreach (group, u->table.groups)
    mihomo_group_get (*group)->locks--;
  domain_slot_t *e;
  vec_foreach (e, u->policy.entries)
    if (e->kind > DOMAIN_REGEX)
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
      vlib_process_suspend (vm, 1);
      upload_t *u;
      pool_foreach (u, uploads)
	if (vlib_time_now (vm) >= u->expires)
	  release (u, false);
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
int
ruleset_check_budget (u64 replaced, u64 next, u64 temporary)
{
  u64 growth = next > replaced ? next - replaced : 0;
  if (resident - replaced + next > resident_limit ||
      resident + staging + temporary + growth > peak_limit)
    {
      failures++;
      account ();
      return VNET_API_ERROR_LIMIT_EXCEEDED;
    }
  return 0;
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
      !!mp->domain_count != !!mp->policy_count || !!mp->domain_count != !!mp->domain_table_id ||
      mp->domain_count > RULESET_MAX || mp->policy_count > RULESET_MAX ||
      mp->fib_count > RULESET_MAX)
    return VNET_API_ERROR_INVALID_VALUE;
  ruleset_t *old = lookup (mp->table_id);
  if (mp->generation != (old ? old->generation : 0) ||
      (old && old->domain_id && mp->domain_count && old->domain_id != mp->domain_table_id))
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
  u64 charge = RULESET_DOMAIN_BYTES * mp->domain_count + RULESET_POLICY_BYTES * mp->policy_count +
	       RULESET_FIB_BYTES * mp->fib_count;
  u64 temp = 1024 + 96ULL * mp->domain_count + 32ULL * mp->policy_count + 80ULL * mp->fib_count;
  if (mp->domain_count)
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
  if (mp->domain_count)
    {
      u->table.index = domain_fib_index_alloc (mp->domain_count);
      vec_alloc (u->table.groups, mp->domain_count);
      vec_alloc (u->table.index->keys, mp->domain_count);
      vec_alloc (u->policy.entries, mp->policy_count);
    }
  if (mp->fib_count)
    vec_alloc (u->prefixes, mp->fib_count);
  *handle = u->handle = ++serial;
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
      if (slot.kind != DOMAIN_IP || hash_get (u->seen, prefix))
	return VNET_API_ERROR_INVALID_VALUE;
      hash_set (u->seen, prefix, 1);
      vec_add1 (u->prefixes, slot);
    }
  else
    vec_add1 (u->policy.entries, slot);
  if (slot.kind > DOMAIN_REGEX)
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
      if (stream == POLICY && vec_end (u->policy.entries)[-1].kind > DOMAIN_REGEX)
	extra += RULESET_ACTION_BYTES;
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
  return same_rows (p->entries, u->policy.entries) &&
	 vec_len (t->groups) == vec_len (u->table.groups) &&
	 !memcmp (t->groups, u->table.groups, vec_bytes (t->groups)) &&
	 !memcmp (a->keys, b->keys, vec_bytes (a->keys)) &&
	 vec_len (a->strings) == vec_len (b->strings) &&
	 !memcmp (a->strings, b->strings, vec_bytes (a->strings));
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
  return rv ? rv : domain_compile (&u->table);
}

/* All fallible input checks precede the barrier. The native IPv4 helper
   skips an already-installed prefix with the same group. */
static void
publish (upload_t *u, ruleset_t *set, u64 removed, u64 added)
{
  u64 growth = added > removed ? added - removed : 0;
  peak = clib_max (peak, resident + staging + growth);
  vlib_main_t *vm = vlib_get_main ();
  vlib_worker_thread_barrier_sync (vm);
  /* The last old prefix may be the last reference to this IPv4 FIB. */
  fib_table_lock (u->policy.fib, FIB_PROTOCOL_IP4, mihomo_main.source);
  domain_slot_t *e;
  vec_foreach (e, set->prefixes)
    if (!hash_get (u->seen, ((u64) e->len << 32) | e->address.as_u32))
      {
	mihomo_rule_key_t key = { set->id, e->address, e->len };
	int rv = mihomo_fib_rule_add_del (false, key, 0);
	ASSERT (!rv);
      }
  vec_foreach (e, u->prefixes)
    {
      mihomo_rule_key_t key = { set->id, e->address, e->len };
      int rv = mihomo_fib_rule_add_del (true, key, mihomo_group_get (e->group)->name);
      ASSERT (!rv);
    }
  if (!u->table.index)
    u->table.id = set->domain_id;
  domain_publish (&u->table, &u->policy);
  fib_table_unlock (u->policy.fib, FIB_PROTOCOL_IP4, mihomo_main.source);
  vlib_worker_thread_barrier_release (vm);
  vec_free (set->prefixes);
  resident = resident - removed + added;
  set->charge = u->charge;
  set->prefixes = u->prefixes;
  set->domain_id = u->table.index ? u->table.id : 0;
  set->generation = ++serial;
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
	  u64 removed = (old ? old->charge : 0) +
			domain_private_program_bytes (p ? domain_tables + p->table_index : 0);
	  u64 bytes = domain_private_program_bytes (&u->table);
	  rv = ruleset_check_budget (removed, u->charge + bytes, bytes);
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
