/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo/flow/connections.h>
#include <mihomo/flow/fakeip.h>
#include <vlib/api/api.h>
#include <vppinfra/interrupt.h>
#include <mihomo/mihomo.api_enum.h>

#define REPLY_MSG_ID_BASE mihomo_main.msg_id_base
#include <vlibapi/api_helper_macros.h>

#define PAGE_SIZE_MAX 64
#define REQUEST_LIMIT 32
STATIC_ASSERT (REQUEST_LIMIT == BITS (u32), "request bitmap size");

typedef enum
{
  LIST,
  CLOSE_ONE,
  CLOSE_ALL,
} operation_t;

/* A single owner at a time fills this page. Main alone allocates, replies
   and releases it. Never retain an API message or a pointer into a pool. */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cache0);
  u32 client_index, context;
  u32 table, tenant, cursor, scan;
  u64 id, lookup;
  f64 started;
  operation_t op;
  int rv;
  bool done, abandoned;
  u8 count;
  u32 indices[PAGE_SIZE_MAX];
  u8 order[PAGE_SIZE_MAX];
  vl_api_mihomo_connection_t rows[PAGE_SIZE_MAX];
} request_t;

mihomo_connection_owner_t *mihomo_connection_owners;
static vlib_node_registration_t connections_node;
static request_t *requests;
static u32 busy;

void
mihomo_connections_init (u32 capacity)
{
  vec_validate_aligned (mihomo_connection_owners, vlib_num_workers (), CLIB_CACHE_LINE_BYTES);
  mihomo_connection_owner_t *w;
  vec_foreach (w, mihomo_connection_owners)
    {
      clib_bitmap_alloc (w->active, capacity);
      clib_bitmap_alloc (w->words, vec_len (w->active));
      clib_interrupt_init (&w->requests, REQUEST_LIMIT);
      w->last = -1;
      w->sweep = INDEX_INVALID;
    }
}

static index_t
connection_tenant (u32 table_id)
{
  u32 fib = fib_table_find (FIB_PROTOCOL_IP4, table_id);
  if (fib >= vec_len (mihomo_main.config_by_fib))
    return INDEX_INVALID;
  mihomo_fib_config_t *cfg = mihomo_main.config_by_fib + fib;
  if (cfg->mode != MIHOMO_STATEFUL || cfg->context_id != table_id)
    return INDEX_INVALID;
  return cfg->tenant_index;
}

static sfdp_session_t *
connection_at (u32 index, const request_t *r)
{
  mihomo_flow_binding_t *b = &mihomo_flow (index)->binding;
  if (b->outbound == INDEX_INVALID && !b->sniff_slot && !mihomo_fakeip_bound (index))
    return 0;
  sfdp_session_t *session = sfdp_session_at_index_no_check (index);
  ASSERT (session->owning_thread_index == vlib_get_thread_index ());
  if (session->tenant_idx != r->tenant ||
      mihomo_session (session)->generation != mihomo_generation (r->tenant) ||
      session->type != SFDP_SESSION_TYPE_IP4 ||
      session->keys[SFDP_SESSION_KEY_PRIMARY].key4.context_id != r->table)
    return 0;
  return session;
}

static u64
traffic_bytes (vlib_combined_counter_main_t *counter, u32 slot)
{
  vlib_counter_t value;
  vlib_get_combined_counter (counter, slot, &value);
  return value.bytes;
}

static void
encode_connection (u32 index, f64 now, vl_api_mihomo_connection_t *out)
{
  sfdp_session_t *session = sfdp_session_at_index_no_check (index);
  sfdp_session_ip4_key_t key;
  sfdp_normalise_ip4_key (session, &key, SFDP_SESSION_KEY_PRIMARY);
  out->id = session->session_id;
  out->protocol = session->proto;
  clib_memcpy_fast (out->source, &key.ip4_key.ip_addr_lo, sizeof (out->source));
  clib_memcpy_fast (out->destination, &key.ip4_key.ip_addr_hi, sizeof (out->destination));
  out->source_port = key.ip4_key.port_lo;
  out->destination_port = key.ip4_key.port_hi;
  out->age_ms = clib_max (0., now - session->created_at) * 1000;
  vlib_combined_counter_main_t *ctr = &sfdp_main.per_session_ctr[SFDP_FLOW_COUNTER_LOOKUP];
  out->upload = traffic_bytes (ctr, 2 * index);
  out->download = traffic_bytes (ctr, 2 * index + 1);
  clib_memset (out->host, 0, sizeof (out->host));
  if (mihomo_fakeip_bound (index))
    mihomo_main.dns->held_name (mihomo_flow (index)->fakeip.handle, (char *) out->host);
  index_t leaf = mihomo_flow (index)->binding.outbound;
  clib_memset (out->outbound, 0, sizeof (out->outbound));
  if (leaf != INDEX_INVALID)
    {
      const u8 *name = mihomo_outbound_get (leaf)->name;
      clib_memcpy_fast (out->outbound, name, clib_min (vec_len (name), sizeof (out->outbound)));
    }
}

/* Preserve the SFDP index cursor across owners. Keep the lowest 64
   indices, moving only byte-sized row numbers when merging sorted runs. */
static void
merge_row (request_t *r, u32 index, f64 now)
{
  u32 pos = r->count;
  while (pos && r->indices[r->order[pos - 1]] > index)
    pos--;
  if (pos && r->indices[r->order[pos - 1]] == index)
    return;
  u8 slot = r->count < PAGE_SIZE_MAX ? r->count++ : r->order[PAGE_SIZE_MAX - 1];
  memmove (r->order + pos + 1, r->order + pos, r->count - pos - 1);
  r->order[pos] = slot;
  r->indices[slot] = index;
  encode_connection (index, now, r->rows + slot);
}

static void
reply (request_t *mp)
{
  int rv = mp->rv;
  if (mp->op != LIST)
    {
      vl_api_mihomo_connections_close_reply_t *rmp;
      REPLY_MACRO_END (VL_API_MIHOMO_CONNECTIONS_CLOSE_REPLY);
      return;
    }

  vl_api_mihomo_connections_get_reply_t *rmp;
  u32 next = mp->count == PAGE_SIZE_MAX ? mp->indices[mp->order[mp->count - 1]] + 1 : 0;
  u32 tenant = connection_tenant (mp->table);
  REPLY_MACRO3_END (VL_API_MIHOMO_CONNECTIONS_GET_REPLY, mp->count * sizeof (mp->rows[0]), ({
		      rmp->next_cursor = next < sfdp_num_sessions () ? next : 0;
		      rmp->upload_total =
			tenant == mp->tenant ? traffic_bytes (&mihomo_main.traffic, 2 * tenant) : 0;
		      rmp->download_total = tenant == mp->tenant ?
					      traffic_bytes (&mihomo_main.traffic, 2 * tenant + 1) :
					      0;
		      rmp->count = mp->count;
		      for (u32 i = 0; i < mp->count; i++)
			rmp->connections[i] = mp->rows[mp->order[i]];
		    }));
}

static void
dispatch (request_t *r, u32 owner)
{
  mihomo_connection_owner_t *w = mihomo_connection_owners + owner;
  clib_atomic_fence_rel ();
  clib_interrupt_set_atomic (w->requests, r - requests);
  clib_atomic_fence_rel ();
  vlib_node_set_interrupt_pending (vlib_get_main_by_index (owner), connections_node.index);
}

/* The bitmap is local to this owner, including deletion from sfdp-expire.
   A table with many unrelated tenants yields after one frame of candidates. */
static bool
walk (mihomo_connection_owner_t *w, request_t *r, f64 now)
{
  /* A withdrawal needs just the owner cursor, without an API response page. */
  u32 *scan = r ? &r->scan : &w->sweep;
  u32 budget = VLIB_FRAME_SIZE;
  uword word = clib_bitmap_next_set (w->words, *scan / uword_bits);
  while (word != ~0UL)
    {
      uword bits = w->active[word];
      if (word == *scan / uword_bits)
	bits &= ~((uword) 0) << (*scan % uword_bits);
      uword bit;
      foreach_set_bit_index (bit, bits)
	{
	  u32 index = word * uword_bits + bit;
	  if (r && r->count == PAGE_SIZE_MAX && index >= r->indices[r->order[PAGE_SIZE_MAX - 1]])
	    return true;
	  sfdp_session_t *s = sfdp_session_at_index_no_check (index);
	  if (!r)
	    {
	      if (mihomo_session (s)->generation != mihomo_generation (s->tenant_idx))
		sfdp_expire_owned_session (index);
	    }
	  else if (connection_at (index, r))
	    {
	      if (r->op == LIST)
		merge_row (r, index, now);
	      else if (s->created_at <= r->started)
		sfdp_expire_owned_session (index);
	    }
	  if (!--budget)
	    {
	      *scan = index + 1;
	      return false;
	    }
	}
      word = clib_bitmap_next_set (w->words, word + 1);
    }
  return true;
}

static void
service (vlib_main_t *vm, mihomo_connection_owner_t *w, request_t *r)
{
  u32 owner = vm->thread_index;
  if (!r->done)
    {
      if (r->op == CLOSE_ONE)
	{
	  u32 index = sfdp_session_index_from_lookup (r->lookup);
	  sfdp_session_t *s = clib_bitmap_get (w->active, index) ? connection_at (index, r) : 0;
	  if (s && s->session_id == r->id &&
	      s->session_version == sfdp_session_version_from_lookup (r->lookup))
	    r->rv = sfdp_expire_owned_session (index);
	}
      else if (!walk (w, r, vlib_time_now (vm)))
	{
	  dispatch (r, owner);
	  return;
	}
      else if (owner + 1 < vec_len (mihomo_connection_owners))
	{
	  r->scan = r->cursor;
	  dispatch (r, owner + 1);
	  return;
	}
      if (owner)
	{
	  r->done = true;
	  dispatch (r, 0);
	  return;
	}
    }
  ASSERT (!owner);
  if (!r->abandoned)
    reply (r);
  busy &= ~(1u << (r - requests));
}

/* A service change runs under the worker barrier. Coalesce withdrawals
   and let each owner expire only its retired Mihomo flows, one frame at a time. */
void
mihomo_connections_drain (void)
{
  mihomo_connection_owner_t *w;
  vec_foreach (w, mihomo_connection_owners)
    {
      w->sweep = 0;
      vlib_node_set_interrupt_pending (vlib_get_main_by_index (w - mihomo_connection_owners),
				       connections_node.index);
    }
}

VLIB_NODE_FN (connections_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  mihomo_connection_owner_t *w = mihomo_connection_owners + vm->thread_index;
  int start = w->last, id = start;
  u32 processed = 0;
  while (processed < 4 && (id = clib_interrupt_get_next_and_clear (w->requests, id)) >= 0)
    {
      /* get_next_and_clear acquires the remote bitmap with a seq-cst exchange. */
      service (vm, w, requests + id);
      processed++;
    }
  w->last = id;
  if (w->sweep != INDEX_INVALID && walk (w, 0, 0))
    w->sweep = INDEX_INVALID;
  if (id >= 0 || start >= 0 || w->sweep != INDEX_INVALID)
    vlib_node_set_interrupt_pending (vm, node->node_index);
  return processed;
}

VLIB_REGISTER_NODE (connections_node, static) = {
  .name = "mihomo-connections",
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};

static request_t *
allocate_request (u32 client, u32 context, u32 table, u32 tenant, operation_t op)
{
  if (!requests)
    vec_validate_aligned (requests, REQUEST_LIMIT - 1, CLIB_CACHE_LINE_BYTES);
  u32 slot = count_trailing_zeros (~busy);
  busy |= 1u << slot;
  request_t *r = requests + slot;
  clib_memset (r, 0, STRUCT_OFFSET_OF (request_t, indices));
  r->client_index = client;
  r->context = context;
  r->tenant = tenant;
  r->table = table;
  r->op = op;
  r->started = vlib_time_now (vlib_get_main ());
  return r;
}

void
mihomo_connections_get (vl_api_mihomo_connections_get_t *mp)
{
  u32 tenant = connection_tenant (mp->table_id);
  if (tenant == INDEX_INVALID || busy == ~0u)
    {
      vl_api_mihomo_connections_get_reply_t *rmp;
      int rv = tenant == INDEX_INVALID ? 0 : VNET_API_ERROR_LIMIT_EXCEEDED;
      REPLY_MACRO3_ZERO_END (VL_API_MIHOMO_CONNECTIONS_GET_REPLY, 0, ({}));
      return;
    }
  request_t *r = allocate_request (mp->client_index, mp->context, mp->table_id, tenant, LIST);
  r->scan = r->cursor = mp->cursor;
  dispatch (r, 0);
}

void
mihomo_connections_close (vl_api_mihomo_connections_close_t *mp)
{
  u32 tenant = connection_tenant (mp->table_id);
  clib_bihash_kv_8_8_t kv = { .key = mp->id };
  int rv = mp->all ? 0 : VNET_API_ERROR_NO_SUCH_ENTRY;
  if (tenant == INDEX_INVALID)
    goto immediate;
  if (!mp->all && (clib_bihash_search_inline_8_8 (&sfdp_main.session_index_by_id, &kv) ||
		   sfdp_thread_index_from_lookup (kv.value) >= vec_len (mihomo_connection_owners)))
    goto immediate;
  if (busy == ~0u)
    {
      rv = VNET_API_ERROR_LIMIT_EXCEEDED;
      goto immediate;
    }
  request_t *r = allocate_request (mp->client_index, mp->context, mp->table_id, tenant,
				   mp->all ? CLOSE_ALL : CLOSE_ONE);
  r->id = mp->id;
  r->lookup = kv.value;
  r->rv = rv;
  dispatch (r, mp->all ? 0 : sfdp_thread_index_from_lookup (kv.value));
  return;
immediate:
  {
    vl_api_mihomo_connections_close_reply_t *rmp;
    REPLY_MACRO_END (VL_API_MIHOMO_CONNECTIONS_CLOSE_REPLY);
  }
}

/* A disconnected socket can be reused before its owner returns the page.
   Main suppresses the reply and releases the slot only on completion. */
static clib_error_t *
connections_reap (u32 client)
{
  uword slot;
  foreach_set_bit_index (slot, busy)
    if (requests[slot].client_index == client)
      requests[slot].abandoned = true;
  return 0;
}

VL_MSG_API_REAPER_FUNCTION (connections_reap);
