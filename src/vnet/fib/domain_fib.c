/* SPDX-License-Identifier: Apache-2.0 */
#include <vnet/fib/domain_fib.h>

domain_fib_t *domain_fibs;
static uword *domain_by_id;

u32
domain_fib_find (u32 id)
{
  uword *found = hash_get (domain_by_id, id);
  return found ? *found : FIB_NODE_INDEX_INVALID;
}

u32
domain_fib_create_and_lock (u32 id, fib_source_t source, bool anonymous)
{
  u32 fi = anonymous ? FIB_NODE_INDEX_INVALID : domain_fib_find (id);
  if (fi == FIB_NODE_INDEX_INVALID)
    {
      domain_fib_t *fib;
      pool_get_aligned_zero (domain_fibs, fib, CLIB_CACHE_LINE_BYTES);
      fi = fib - domain_fibs;
      fib->table.ft_index = fi;
      fib->table.ft_table_id = id;
      fib->table.ft_proto = FIB_PROTOCOL_DOMAIN;
      fib->table.ft_flow_hash_config = IP_FLOW_HASH_DEFAULT;
      if (!anonymous)
        hash_set (domain_by_id, id, fi);
    }
  fib_table_lock (fi, FIB_PROTOCOL_DOMAIN, source);
  return fi;
}

void
domain_fib_destroy (u32 fi)
{
  domain_fib_t *fib = domain_fib_get (fi);
  fib_table_assert_empty (&fib->table);
  if (domain_fib_find (fib->table.ft_table_id) == fi)
    hash_unset (domain_by_id, fib->table.ft_table_id);
  vec_free (fib->table.ft_locks);
  vec_free (fib->table.ft_src_route_counts);
  vec_free (fib->entries);
  vec_free (fib->lbs);
  domain_fib_index_free (fib->index);
  pool_put (domain_fibs, fib);
}

void
domain_fib_walk (u32 fi, fib_table_walk_fn_t fn, void *ctx)
{
  domain_fib_t *fib = domain_fib_get (fi);
  fib_node_index_t *entry;
  vec_foreach (entry, fib->entries)
    if (*entry != FIB_NODE_INDEX_INVALID && fn (*entry, ctx) == FIB_TABLE_WALK_STOP)
      break;
}

/* Dense bulk install under the worker barrier. Grow both per-worker
   stats vectors once for the new load balances, reusing free LB indices. */
void
domain_fib_reserve (u32 fi, u32 count)
{
  domain_fib_t *fib = domain_fib_get (fi);
  u32 used = vec_len (fib->entries);
  if (count <= used)
    return;
  vec_validate_init_empty (fib->entries, count - 1, FIB_NODE_INDEX_INVALID);
  vec_validate_init_empty_aligned (fib->lbs, count - 1, INDEX_INVALID, CLIB_CACHE_LINE_BYTES);
  u32 growth = count - used;
  fib_entry_pool_alloc (growth);
  u32 last = pool_elts (load_balance_pool) + growth - 1;
  if (last >= vec_len (load_balance_pool))
    {
      if (growth > pool_free_elts (load_balance_pool))
        load_balance_pool_alloc (last + 1 - pool_len (load_balance_pool));
      vlib_validate_combined_counter (&load_balance_main.lbm_to_counters, last);
      vlib_validate_combined_counter (&load_balance_main.lbm_via_counters, last);
    }
}

/* Installation contributes a stable LB before the control-plane insert.
   Back-walks update that LB in place, just as for an IPv4 FIB. */
void
domain_fib_forwarding_update (u32 fi, u32 key, index_t lb)
{
  domain_fib_t *fib = domain_fib_get (fi);
  vec_validate_init_empty_aligned (fib->lbs, key, INDEX_INVALID, CLIB_CACHE_LINE_BYTES);
  fib->lbs[key] = lb;
}

domain_fib_index_t *
domain_fib_index_alloc (u32 count)
{
  domain_fib_index_t *index = clib_mem_alloc_aligned (sizeof (*index), CLIB_CACHE_LINE_BYTES);
  clib_memset (index, 0, sizeof (*index));
  /* Target six of seven inline pairs before bihash rounds to a power of
     two. Only callers with an exact count reserve the key vector. */
  clib_bihash_init_8_8 (&index->names, "domain-fib", (count + 5ULL) / 6, 0);
  return index;
}

void
domain_fib_index_free (domain_fib_index_t *index)
{
  if (!index)
    return;
  clib_bihash_free_8_8 (&index->names);
  vec_free (index->strings);
  vec_free (index->keys);
  vec_free (index->slot_keys);
  clib_mem_free (index);
}

int
domain_fib_index_add (domain_fib_index_t *index, u8 kind, const u8 *name, u32 len)
{
  if (!len || len > 255 || kind < DOMAIN_FIB_EXACT || kind > DOMAIN_FIB_REGEX)
    return VNET_API_ERROR_INVALID_VALUE;
  u32 id = domain_fib_find_key (index, kind, name, len);
  if (id != ~0)
    {
      domain_fib_key_t duplicate = index->keys[id];
      vec_add1 (index->keys, duplicate);
      return 0;
    }
  domain_fib_key_t key = { .kind = kind, .length = len, .canonical = vec_len (index->keys),
                           .offset = vec_len (index->strings), .collision = ~0 };
  clib_bihash_kv_8_8_t kv = { .key = domain_fib_hash (kind, name, len) };
  if (!clib_bihash_search_inline_8_8 (&index->names, &kv))
    key.collision = kv.value;
  kv.value = key.canonical;
  if (clib_bihash_add_del_8_8 (&index->names, &kv, 1))
    return VNET_API_ERROR_NO_MEMORY;
  vec_add (index->strings, name, len);
  vec_add1 (index->strings, 0);
  vec_add1 (index->keys, key);
  if (kind == DOMAIN_FIB_EXACT)
    index->exact = true;
  if (kind == DOMAIN_FIB_SUFFIX)
    {
      index->suffix = true;
      index->suffix_lengths[len >> 6] |= 1ULL << (len & 63);
    }
  return 0;
}

typedef struct
{
  clib_bihash_kv_8_8_t kv;
  u64 hash;
  u32 len;
  u8 name[254];
} domain_probe_t;

/* Interleave independent exact probes, then apply the label and pattern
   engines to separate names. A single Session lookup skips prefetches. */
static_always_inline void
lookup_inline (domain_fib_query_t *queries, domain_probe_t *probes, u32 count)
{
  for (u32 i = 0; i < count; i++)
    {
      domain_fib_query_t *q = queries + i;
      domain_probe_t *probe = probes + i;
      domain_fib_index_t *index = domain_fib_get (q->fi)->index;
      probe->len = index && q->name ? strnlen (q->name, sizeof (probe->name)) : 0;
      if (PREDICT_FALSE (probe->len == sizeof (probe->name)))
        {
          q->best = ~0;
          probe->len = 0;
        }
      if (!probe->len)
        continue;
      for (u32 j = 0; j < probe->len; j++)
        {
          u8 c = q->name[j];
          probe->name[j] = c >= 'A' && c <= 'Z' ? c + 32 : c;
        }
      if (index->exact)
        {
          probe->kv.key = domain_fib_hash (DOMAIN_FIB_EXACT, probe->name, probe->len);
          probe->hash = clib_bihash_hash_8_8 (&probe->kv);
          if (count > 1)
            clib_bihash_prefetch_bucket_8_8 (&index->names, probe->hash);
        }
    }
  if (count > 1)
    for (u32 i = 0; i < count; i++)
      {
        domain_fib_index_t *index = domain_fib_get (queries[i].fi)->index;
        if (probes[i].len && index->exact)
          clib_bihash_prefetch_data_8_8 (&index->names, probes[i].hash);
      }
  for (u32 i = 0; i < count; i++)
    {
      domain_fib_query_t *q = queries + i;
      domain_probe_t *probe = probes + i;
      if (!probe->len)
        continue;
      domain_fib_t *fib = domain_fib_get (q->fi);
      domain_fib_index_t *index = fib->index;
      if (index->exact)
        {
          u32 id = domain_fib_search (index, probe->name, probe->len, probe->kv, probe->hash);
          if (id != ~0)
            q->best = clib_min (q->best, q->ranks[id]);
        }
      if (q->best > q->first_suffix && index->suffix)
        q->best = CLIB_MARCH_FN_SELECT (domain_fib_suffix) (index, q->ranks, probe->name,
                                                         probe->len, q->best);
      if (q->best > q->first_pattern && fib->scan)
        q->best = fib->scan (q->fi, probe->name, probe->len, q->ranks, q->best);
    }
}

u32
domain_fib_lookup (u32 fi, const char *name, const u32 *ranks, u32 fallback)
{
  domain_fib_query_t query = { .fi = fi, .name = name, .ranks = ranks, .best = fallback };
  domain_probe_t probe;
  lookup_inline (&query, &probe, 1);
  return query.best;
}

void
domain_fib_lookup_batch (domain_fib_query_t *queries, u32 count)
{
  domain_probe_t probes[DOMAIN_FIB_BATCH_SIZE];
  while (count >= DOMAIN_FIB_BATCH_SIZE)
    {
      lookup_inline (queries, probes, DOMAIN_FIB_BATCH_SIZE);
      queries += DOMAIN_FIB_BATCH_SIZE;
      count -= DOMAIN_FIB_BATCH_SIZE;
    }
  if (count == 1)
    lookup_inline (queries, probes, 1);
  else if (count)
    lookup_inline (queries, probes, count);
}

static clib_error_t *
show_domain_fib (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  u32 table_id = 0;
  bool filter = unformat (input, "table %u", &table_id);
  bool summary = unformat (input, "summary");
  domain_fib_t *fib;
  pool_foreach (fib, domain_fibs)
    {
      if (filter && fib->table.ft_table_id != table_id)
        continue;
      vlib_cli_output (vm, "domain table %u index %u entries %u locks %u",
                       fib->table.ft_table_id, fib->table.ft_index,
                       fib->table.ft_total_route_counts, fib->table.ft_total_locks);
      if (summary)
        continue;
      for (u32 i = 0; i < vec_len (fib->entries); i++)
        {
          if (fib->entries[i] == FIB_NODE_INDEX_INVALID)
            continue;
          domain_fib_index_t *index = fib->index;
          u32 id = index && i < vec_len (index->slot_keys) ? index->slot_keys[i] : i;
          if (index && id < vec_len (index->keys))
            {
              domain_fib_key_t *key = &index->keys[id];
              vlib_cli_output (vm, "  [%u] kind %u %s", i, key->kind, fib->index->strings + key->offset);
            }
          vlib_cli_output (vm, "%U", format_fib_entry, fib->entries[i], FIB_ENTRY_FORMAT_DETAIL);
        }
    }
  return 0;
}

VLIB_CLI_COMMAND (show_domain_fib_command, static) = {
  .path = "show domain fib",
  .short_help = "show domain fib [table <id>] [summary]",
  .function = show_domain_fib,
};
