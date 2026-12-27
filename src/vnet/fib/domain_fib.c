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
  clib_bihash_init_8_8 (&index->names, "domain-fib", count, 0);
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

u32
domain_fib_lookup (u32 fi, const char *name, const u32 *ranks, u32 fallback)
{
  domain_fib_t *fib = domain_fib_get (fi);
  domain_fib_index_t *index = fib->index;
  u32 best = fallback;
  if (!index || !name || !*name)
    return best;
  u32 len = strnlen (name, 254);
  if (len > 253)
    return ~0;
  u8 normalized[254];
  for (u32 i = 0; i < len; i++)
    normalized[i] = name[i] >= 'A' && name[i] <= 'Z' ? name[i] + 32 : name[i];
  if (index->exact)
    {
      u32 id = domain_fib_find_key (index, DOMAIN_FIB_EXACT, normalized, len);
      if (id != ~0)
        best = clib_min (best, ranks[id]);
    }
  if (best && index->suffix)
    best = CLIB_MARCH_FN_SELECT (domain_fib_suffix) (index, ranks, normalized, len, best);
  if (best && fib->scan)
    best = fib->scan (fi, normalized, len, ranks, best);
  return best;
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
          if (fib->index && i < vec_len (fib->index->keys))
            {
              domain_fib_key_t *key = &fib->index->keys[i];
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
