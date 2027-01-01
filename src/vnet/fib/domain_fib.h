/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <vnet/fib/fib_table.h>
#include <vnet/dpo/load_balance.h>
#include <vppinfra/bihash_8_8.h>

typedef enum
{
  DOMAIN_FIB_EXACT = 1,
  DOMAIN_FIB_SUFFIX,
  DOMAIN_FIB_KEYWORD,
  DOMAIN_FIB_REGEX,
} domain_fib_kind_t;

/* The same canonical key can occur several times. Only occurrences
   carry forwarding information. No string or pointer in fib_prefix_t. */
typedef struct
{
  u32 offset, collision, canonical;
  u8 kind, length;
  u16 reserved;
} domain_fib_key_t;
STATIC_ASSERT_SIZEOF (domain_fib_key_t, 16);

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cache0);
  domain_fib_key_t *keys;
  u8 *strings;
  u64 suffix_lengths[4];
  bool exact, suffix;
  /* Optional representative key per forwarding slot for shared routes. */
  u32 *slot_keys;
  CLIB_CACHE_LINE_ALIGN_MARK (cache1);
  clib_bihash_8_8_t names;
} domain_fib_index_t;

STATIC_ASSERT_OFFSET_OF (domain_fib_index_t, names, CLIB_CACHE_LINE_BYTES);

/* Pattern engines are optional. The caller supplies ranks in the order
   of its policy, so more than one policy can use the same domain table. */
typedef u32 (domain_fib_scan_fn_t) (u32 fib_index, const u8 *name, u32 len,
                                    const u32 *ranks, u32 best);

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cache0);
  index_t *lbs;
  domain_fib_index_t *index;
  domain_fib_scan_fn_t *scan;
  fib_node_index_t *entries;
  CLIB_CACHE_LINE_ALIGN_MARK (cache1);
  fib_table_t table;
} domain_fib_t;
STATIC_ASSERT_OFFSET_OF (domain_fib_t, table, CLIB_CACHE_LINE_BYTES);

__clib_export extern domain_fib_t *domain_fibs;

static_always_inline domain_fib_t *
domain_fib_get (u32 fi)
{
  return pool_elt_at_index (domain_fibs, fi);
}

static_always_inline fib_node_index_t
domain_fib_entry_lookup (u32 fi, u32 key)
{
  domain_fib_t *fib = domain_fib_get (fi);
  return key < vec_len (fib->entries) ? fib->entries[key] : FIB_NODE_INDEX_INVALID;
}

static_always_inline const dpo_id_t *
domain_fib_forwarding_lookup (u32 fi, u32 key)
{
  domain_fib_t *fib = domain_fib_get (fi);
  if (PREDICT_FALSE (key >= vec_len (fib->lbs) || fib->lbs[key] == INDEX_INVALID))
    return 0;
  return load_balance_get_bucket (fib->lbs[key], 0);
}

static_always_inline u64
domain_fib_hash (u8 kind, const u8 *name, u32 len)
{
  return ((u64) kind << 32) | clib_crc32c ((u8 *) name, len);
}

static_always_inline u32
domain_fib_search (domain_fib_index_t *index, const u8 *name, u32 len,
                   clib_bihash_kv_8_8_t kv, u64 hash)
{
  if (!clib_bihash_search_inline_with_hash_8_8 (&index->names, hash, &kv))
    for (u32 i = kv.value; i != ~0; i = index->keys[i].collision)
      {
        const domain_fib_key_t *key = &index->keys[i];
        if (key->length == len && !memcmp (index->strings + key->offset, name, len))
          return i;
      }
  return ~0;
}

static_always_inline u32
domain_fib_find_key (domain_fib_index_t *index, u8 kind, const u8 *name, u32 len)
{
  clib_bihash_kv_8_8_t kv = { .key = domain_fib_hash (kind, name, len) };
  return domain_fib_search (index, name, len, kv, clib_bihash_hash_8_8 (&kv));
}

#define DOMAIN_FIB_BATCH_SIZE 4
typedef struct
{
  const char *name;
  const u32 *ranks;
  u32 fi;
  u32 best; /* Initialized to the fallback rank. */
  /* Optional policy lower bounds. Zero enables every candidate. */
  u32 first_suffix, first_pattern;
} domain_fib_query_t;

__clib_export void domain_fib_reserve (u32 fi, u32 count);
__clib_export void domain_fib_lookup_batch (domain_fib_query_t *queries, u32 count);
__clib_export domain_fib_index_t *domain_fib_index_alloc (u32 count);
__clib_export void domain_fib_index_free (domain_fib_index_t *index);
__clib_export int domain_fib_index_add (domain_fib_index_t *index, u8 kind, const u8 *name, u32 len);
__clib_export u32 domain_fib_lookup (u32 fi, const char *name, const u32 *ranks, u32 fallback);

u32 domain_fib_find (u32 id);
u32 domain_fib_create_and_lock (u32 id, fib_source_t source, bool anonymous);
void domain_fib_destroy (u32 fi);
void domain_fib_walk (u32 fi, fib_table_walk_fn_t fn, void *ctx);
void domain_fib_forwarding_update (u32 fi, u32 key, index_t lb);
extern u32 (*domain_fib_suffix_selected) (domain_fib_index_t *, const u32 *, const u8 *, u32, u32);
