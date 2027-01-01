/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_dns/mihomo_dns.h>
#include <mihomo/policy/pattern.h>
#include <vppinfra/tw_timer_1t_3w_1024sl_ov.h>
#include <vlibapi/api.h>
#include <vlib/api/api.h>
#include <mihomo_dns/resolver.h>
#include <vnet/ip/ip_interface.h>
#include <mihomo_dns/fakeip/mihomo_fakeip.api_enum.h>
#include <mihomo_dns/fakeip/mihomo_fakeip.api_types.h>

#define REPLY_MSG_ID_BASE mihomo_dns_main.fakeip_msg_id_base
#include <vlibapi/api_helper_macros.h>

typedef vl_api_mihomo_fakeip_pool_t config_t;
typedef vl_api_mihomo_fakeip_filter_t filter_t;

/* Pin before reading the record or its deadline. Only the owner can
   withdraw a live slot, and only when its last reference has gone. */
typedef struct
{
  u32 state;
  u32 prev_free;
  union
  {
    u64 until_ms;
    u32 next_free;
  };
} slot_t;
STATIC_ASSERT_SIZEOF (slot_t, 16);
STATIC_ASSERT_OFFSET_OF (slot_t, until_ms, 8);

/* A slot index selects the owning vector and its element. Only the DNS
   owner allocates a vector, at full length on the first lease. No resize
   is possible until the last reference to every record has drained. */
#define PAGE_NAMES 64
typedef struct
{
  u32 next_released;
  u8 length;
  char name[254];
} name_record_t;
STATIC_ASSERT_SIZEOF (name_record_t, 260);

typedef struct
{
  name_record_t *records;
  u32 live;
} name_page_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (readers);
  slot_t *slots;
  name_page_t *pages;
  u32 base, used;
  bool enabled;
  config_t cfg;
  CLIB_CACHE_LINE_ALIGN_MARK (writer);
  uword *by_name;
  filter_t *filters;
  u32 high_water, free_head;
  u64 page_bytes;
} mapping_t;
STATIC_ASSERT_SIZEOF (mapping_t, 2 * CLIB_CACHE_LINE_BYTES);
STATIC_ASSERT_OFFSET_OF (mapping_t, by_name, CLIB_CACHE_LINE_BYTES);

static tw_timer_wheel_1t_3w_1024sl_ov_t wheel;
static u32 n_timers;
static f64 wakeup;

static mapping_t mappings[64];

static name_record_t *
record (mapping_t *m, u32 index)
{
  return &m->pages[index / PAGE_NAMES].records[index % PAGE_NAMES];
}

/* Only the DNS owner probes or changes these hashes. The probe index
   is never inserted. A stored key is also the reverse lookup index. */
static char probe_name[254];

static char *
domain (hash_t *h, uword index)
{
  return index == ~0u ? probe_name : record (&mappings[h->user], index)->name;
}

static uword
domain_sum (hash_t *h, uword index)
{
  char *name = domain (h, index);
  return hash_memory (name, strlen (name), 0);
}

static uword
domain_equal (hash_t *h, uword a, uword b)
{
  return !strcmp (domain (h, a), domain (h, b));
}

static uword *by_table;
static vlib_node_registration_t expiry_node, release_node, lease_node;
static vlib_simple_counter_main_t pins, unpins;

/* A reference surviving expiry replaces the timer with a single last-release
   notification. Only the owner reclaims or rearms the indexed slot. */
#define WAIT_FOR_RELEASE (1u << 31)
#define SLOT_LIVE	 (1u << 30)
#define REF_MASK	 (SLOT_LIVE - 1)
static __clib_aligned (CLIB_CACHE_LINE_BYTES)
u32 released_head = ~0u;

#define foreach_fakeip_counter(_)                                                                  \
  _ (allocated)                                                                                    \
  _ (renewed)                                                                                      \
  _ (filtered)                                                                                     \
  _ (full)                                                                                         \
  _ (expired)                                                                                      \
  _ (slot_bytes)                                                                                   \
  _ (name_bytes)                                                                                   \
  _ (in_use)
#define _(name) static vlib_simple_counter_main_t name;
foreach_fakeip_counter (_);
#undef _
#define count(m, stat)                                                                             \
  vlib_increment_simple_counter (&stat, vlib_get_thread_index (), (m) - mappings, 1)

static u32
owner (void)
{
  return vlib_num_workers () ? vlib_get_worker_thread_index (0) : 0;
}

static mapping_t *
find_mapping (u32 table_id)
{
  uword *index = hash_get (by_table, table_id);
  return index ? &mappings[*index] : 0;
}

bool
mihomo_fakeip_reserved (u32 table_id, ip4_address_t address)
{
  mapping_t *m = find_mapping (table_id);
  return m && (m->enabled || __atomic_load_n (&m->used, __ATOMIC_ACQUIRE)) &&
	 (clib_net_to_host_u32 (address.as_u32) - m->base) < (1u << (32 - m->cfg.prefix_len));
}

static u64
now_ms (void)
{
  return vlib_time_now (vlib_get_main ()) * 1000;
}

int
mihomo_fakeip_held_name (u64 handle, char *name)
{
  if (!handle || handle > ((u64) ARRAY_LEN (mappings) << 24))
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  u32 key = handle - 1;
  mapping_t *m = &mappings[key >> 24];
  u32 index = key & 0xffffff;
  if (!name || index >= vec_len (m->slots))
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  slot_t *s = &m->slots[index];
  u32 state = __atomic_load_n (&s->state, __ATOMIC_ACQUIRE);
  if (!(state & REF_MASK))
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  clib_memcpy (name, record (m, index)->name, 254);
  return 0;
}

void
mihomo_fakeip_release (u64 handle)
{
  if (!handle || handle > ((u64) ARRAY_LEN (mappings) << 24))
    return;
  u32 key = handle - 1;
  mapping_t *m = &mappings[key >> 24];
  u32 index = key & 0xffffff;
  if (index >= vec_len (m->slots))
    return;
  slot_t *s = &m->slots[index];
  u32 state = __atomic_load_n (&s->state, __ATOMIC_ACQUIRE);
  while (state & REF_MASK)
    {
      bool notify = state == (SLOT_LIVE | WAIT_FOR_RELEASE | 1);
      u32 next = notify ? SLOT_LIVE : state - 1;
      if (!__atomic_compare_exchange_n (&s->state, &state, next, false, __ATOMIC_ACQ_REL,
					__ATOMIC_ACQUIRE))
	continue;
      count (m, unpins);
      if (notify)
	{
	  /* The owner cannot retire this index until it consumes the link. */
	  u32 *link = &record (m, index)->next_released;
	  u32 head = __atomic_load_n (&released_head, __ATOMIC_RELAXED);
	  do
	    *link = head;
	  while (!__atomic_compare_exchange_n (&released_head, &head, key, false, __ATOMIC_RELEASE,
					       __ATOMIC_RELAXED));
	  vlib_node_set_interrupt_pending (vlib_get_main_by_index (owner ()), release_node.index);
	}
      return;
    }
}

/* SFDP releases a flow on its owner. A nonempty entry owns one physical
   pin, so its slot cannot be retired while any local flow still uses it.
   A colliding flow keeps an independent pin even if the entry clears. */
typedef struct
{
  u32 handle, refs;
} flow_pin_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cache0);
  flow_pin_t pins[128];
} flow_pins_t;

STATIC_ASSERT_SIZEOF (flow_pins_t, 1024);
static flow_pins_t *flow_pins;

static_always_inline flow_pin_t *
flow_pin (u32 handle)
{
  u32 key = handle - 1;
  flow_pins_t *worker = flow_pins + vlib_get_thread_index ();
  return worker->pins + ((key ^ (key >> 24)) & (ARRAY_LEN (worker->pins) - 1));
}

static_always_inline bool
pin_slot (mapping_t *m, slot_t *s)
{
  u32 state = __atomic_load_n (&s->state, __ATOMIC_ACQUIRE);
  for (int retry = 0; retry < 8; retry++)
    {
      if (!(state & SLOT_LIVE) || (state & REF_MASK) == REF_MASK)
	break;
      if (__atomic_compare_exchange_n (&s->state, &state, state + 1, false, __ATOMIC_ACQUIRE,
				       __ATOMIC_ACQUIRE))
	{
	  count (m, pins);
	  return true;
	}
    }
  return false;
}

static_always_inline int
hold_mapping_inline (u8 mapping_index, ip4_address_t address, mihomo_fakeip_result_t *out,
		     bool flow)
{
  if (mapping_index >= ARRAY_LEN (mappings) || !out)
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  mapping_t *m = &mappings[mapping_index];
  if (!m->enabled)
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  u32 index = clib_net_to_host_u32 (address.as_u32) - m->base - 4;
  if (index >= m->cfg.capacity)
    return VNET_API_ERROR_NO_SUCH_ENTRY;

  u32 handle = 1 + (((u32) mapping_index << 24) | index);
  flow_pin_t *pin = flow ? flow_pin (handle) : 0;
  if (pin && pin->refs && pin->handle != handle)
    pin = 0;
  bool acquire = !pin || !pin->refs;
  slot_t *s = &m->slots[index];
  if (acquire && !pin_slot (m, s))
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  if (__atomic_load_n (&s->until_ms, __ATOMIC_ACQUIRE) <= now_ms ())
    {
      if (acquire)
	mihomo_fakeip_release (handle);
      return VNET_API_ERROR_NO_SUCH_ENTRY;
    }
  out->handle = handle;
  if (pin)
    {
      if (PREDICT_FALSE (pin->refs == ~0u))
	return VNET_API_ERROR_LIMIT_EXCEEDED;
      pin->handle = handle;
      pin->refs++;
      out->handle |= (u64) (vlib_get_thread_index () + 1) << 32;
    }
  out->resolver_id = m->cfg.resolver_id;
  const name_record_t *r = record (m, index);
  clib_memcpy_fast (out->name, r->name, flow ? r->length + 1 : sizeof (out->name));
  return 0;
}

/* Only shared flow pins carry a one-based owner in the upper word.
   Snapshots can read a held name from another thread without touching
   the owner's counts. Public handles always keep the upper word clear. */
static int
held_flow_name (u64 handle, char *name)
{
  return mihomo_fakeip_held_name ((u32) handle, name);
}

static void
release_flow (u64 handle)
{
  u32 thread = handle >> 32;
  if (thread)
    {
      if (PREDICT_FALSE (thread - 1 != vlib_get_thread_index ()))
	{
	  ASSERT (thread - 1 == vlib_get_thread_index ());
	  return;
	}
      flow_pin_t *pin = flow_pin ((u32) handle);
      if (PREDICT_FALSE (!pin->refs || pin->handle != (u32) handle))
	{
	  ASSERT (pin->refs && pin->handle == (u32) handle);
	  return;
	}
      if (--pin->refs)
	return;
    }
  mihomo_fakeip_release ((u32) handle);
}

/* The forwarding path consumes a C string. Public snapshots also expose
   the zero-filled bytes following the terminator. */
static int
hold_mapping (u8 mapping_index, ip4_address_t address, mihomo_fakeip_result_t *out)
{
  return hold_mapping_inline (mapping_index, address, out, true);
}

__clib_export const mihomo_dns_vft_t mihomo_dns_vft = {
  .hold = hold_mapping,
  .reserved = mihomo_fakeip_reserved,
  .release = release_flow,
  .held_name = held_flow_name,
  .resolve_slot = mihomo_dns_resolve_slot,
};

int
mihomo_fakeip_hold (u32 table_id, ip4_address_t address, mihomo_fakeip_result_t *out)
{
  return hold_mapping_inline (mihomo_fakeip_mapping_index (table_id), address, out, false);
}

int
mihomo_fakeip_lookup (u32 table_id, ip4_address_t address, mihomo_fakeip_result_t *out)
{
  int rv = mihomo_fakeip_hold (table_id, address, out);
  if (!rv)
    {
      mihomo_fakeip_release (out->handle);
      out->handle = 0;
    }
  return rv;
}

static bool
bypass (mapping_t *m, const char *name)
{
  filter_t *filter;
  vec_foreach (filter, m->filters)
    if (mihomo_pattern_matches (name, (char *) filter->pattern))
      return !m->cfg.whitelist;
  return m->cfg.whitelist;
}

static void destroy (mapping_t *m);

/* Only the last quarantined lease triggers a main-thread barrier. */
static void
reap_disabled (void *arg)
{
  mapping_t *m = find_mapping (*(u32 *) arg);
  if (m && !m->enabled && !m->used)
    destroy (m);
}

static void
retire (mapping_t *m, slot_t *s)
{
  u32 state = __atomic_load_n (&s->state, __ATOMIC_ACQUIRE);
  while (true)
    {
      bool busy = state & REF_MASK;
      u32 next = busy ? state | WAIT_FOR_RELEASE : 0;
      if (__atomic_compare_exchange_n (&s->state, &state, next, false, __ATOMIC_ACQ_REL,
				       __ATOMIC_ACQUIRE))
	{
	  if (busy)
	    return;
	  break;
	}
    }
  u32 index = s - m->slots;
  hash_unset (m->by_name, index);
  name_page_t *page = &m->pages[index / PAGE_NAMES];
  if (!--page->live)
    {
      m->page_bytes -= vec_mem_size (page->records);
      vec_free (page->records);
      vlib_set_simple_counter (&name_bytes, owner (), m - mappings, m->page_bytes);
    }
  s->prev_free = ~0u;
  s->next_free = m->free_head;
  if (m->free_head != ~0u)
    m->slots[m->free_head].prev_free = index;
  m->free_head = index;
  u32 used = __atomic_sub_fetch (&m->used, 1, __ATOMIC_RELEASE);
  vlib_set_simple_counter (&in_use, owner (), m - mappings, used);
  count (m, expired);
  if (!used)
    m->high_water = 0;
  if (!used && !m->enabled)
    {
      u32 id = m->cfg.table_id;
      vlib_rpc_call_main_thread (reap_disabled, (u8 *) &id, sizeof (id));
    }
}

/* One native wheel for the sole packet owner. A live slot has exactly one
   timer (or queued expiry). Renewals only extend the absolute deadline.
   A pool cannot be destroyed until its last expiry is dispatched. */
static void
arm (mapping_t *m, u32 index, u64 deadline)
{
  vlib_main_t *vm = vlib_get_main ();
  if (!wheel.timers)
    tw_timer_wheel_init_1t_3w_1024sl_ov (&wheel, 0, .01, ~0u);
  if (!n_timers)
    {
      wheel.last_run_time = clib_max (vlib_time_now (vm), 1e-9);
      wheel.next_run_time = wheel.last_run_time + wheel.timer_interval;
    }
  f64 when = deadline * .001;
  u64 ticks = clib_max ((when - wheel.last_run_time) * wheel.ticks_per_second, 1.0);
  u32 key = ((m - mappings) << 24) | index;
  tw_timer_start_1t_3w_1024sl_ov (&wheel, key, 0, ticks);
  n_timers++;
  if (when < wakeup || n_timers == 1)
    {
      wakeup = 0;
      vlib_node_set_interrupt_pending (vm, expiry_node.index);
    }
}

static void
expire_one (mapping_t *m, u32 index, u64 ms)
{
  slot_t *s = &m->slots[index];
  u64 due = __atomic_load_n (&s->until_ms, __ATOMIC_RELAXED);
  if (due > ms)
    arm (m, index, due);
  else
    retire (m, s);
}

VLIB_NODE_FN (release_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  static u32 pending = ~0u;
  if (pending == ~0u)
    pending = __atomic_exchange_n (&released_head, ~0u, __ATOMIC_ACQUIRE);
  u64 ms = now_ms ();
  for (u32 i = 0; i < VLIB_FRAME_SIZE && pending != ~0u; i++)
    {
      mapping_t *m = &mappings[pending >> 24];
      u32 index = pending & 0xffffff;
      pending = record (m, index)->next_released;
      expire_one (m, index, ms);
    }
  if (pending != ~0u || __atomic_load_n (&released_head, __ATOMIC_ACQUIRE) != ~0u)
    vlib_node_set_interrupt_pending (vm, node->node_index);
  return 0;
}

VLIB_REGISTER_NODE (release_node, static) = {
  .name = "mihomo-fakeip-release",
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};

VLIB_NODE_FN (expiry_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  if (!n_timers)
    return 0;
  f64 now = vlib_time_now (vm);
  u64 ms = now * 1000;
  if (!vec_len (wheel.expired_timer_handles) && now >= wheel.next_run_time)
    {
      tw_timer_expire_timers_1t_3w_1024sl_ov (&wheel, now);
      wheel.next_run_time = wheel.last_run_time + wheel.timer_interval;
    }
  for (u32 i = 0; i < VLIB_FRAME_SIZE && vec_len (wheel.expired_timer_handles); i++)
    {
      u32 key = vec_pop (wheel.expired_timer_handles);
      mapping_t *m = &mappings[key >> 24];
      u32 index = key & 0xffffff;
      expire_one (m, index, ms);
      n_timers--;
    }
  if (vec_len (wheel.expired_timer_handles))
    vlib_node_set_interrupt_pending (vm, node->node_index);
  else if (n_timers)
    {
      u32 ticks = tw_timer_first_expires_in_ticks_1t_3w_1024sl_ov (&wheel);
      wakeup = wheel.last_run_time + (ticks + 1) * wheel.timer_interval;
      vlib_node_schedule (vm, node->node_index, clib_max (wakeup - now, .001));
    }
  return 0;
}

VLIB_REGISTER_NODE (expiry_node, static) = {
  .name = "mihomo-fakeip-expiry",
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};

static hash_pair_t *
find_name (mapping_t *m, const char *name)
{
  clib_memcpy (probe_name, name, strlen (name) + 1);
  return hash_get_pair (m->by_name, ~0u);
}

static void
publish (mapping_t *m, u32 index, const char *name, u64 deadline)
{
  slot_t *s = &m->slots[index];
  if (s->prev_free == ~0u)
    m->free_head = s->next_free;
  else
    m->slots[s->prev_free].next_free = s->next_free;
  if (s->next_free != ~0u)
    m->slots[s->next_free].prev_free = s->prev_free;
  m->high_water = clib_max (m->high_water, index + 1);
  name_page_t *page = &m->pages[index / PAGE_NAMES];
  if (!page->live++)
    {
      u32 count = clib_min (PAGE_NAMES, m->cfg.capacity - (index / PAGE_NAMES) * PAGE_NAMES);
      vec_validate_aligned (page->records, count - 1, CLIB_CACHE_LINE_BYTES);
      m->page_bytes += vec_mem_size (page->records);
      vlib_set_simple_counter (&name_bytes, owner (), m - mappings, m->page_bytes);
    }
  /* The read API exports the entire fixed-width field, including padding. */
  name_record_t *r = record (m, index);
  r->length = strlen (name);
  clib_memset (r->name, 0, sizeof (r->name));
  clib_memcpy (r->name, name, r->length);
  hash_set1 (m->by_name, index);
  arm (m, index, deadline);
  __atomic_store_n (&s->until_ms, deadline, __ATOMIC_RELAXED);
  __atomic_store_n (&s->state, SLOT_LIVE, __ATOMIC_RELEASE);
  u32 used = __atomic_add_fetch (&m->used, 1, __ATOMIC_RELEASE);
  vlib_set_simple_counter (&in_use, owner (), m - mappings, used);
  count (m, allocated);
}

u8
mihomo_fakeip_mapping_index (u32 table_id)
{
  mapping_t *m = find_mapping (table_id);
  return m && m->enabled ? m - mappings : (u8) ~0;
}

int
mihomo_fakeip_allocate (u8 mapping_index, const char *name, ip4_address_t *address, u32 *ttl)
{
  if (mapping_index >= ARRAY_LEN (mappings) || !mappings[mapping_index].enabled ||
      vlib_get_thread_index () != owner ())
    return VNET_API_ERROR_FEATURE_DISABLED;
  mapping_t *m = &mappings[mapping_index];
  if (!name || !name[0] || strnlen (name, 254) == 254 || !address || !ttl)
    return VNET_API_ERROR_INVALID_VALUE;
  if (bypass (m, name))
    {
      count (m, filtered);
      return 1;
    }
  u64 now = now_ms ();
  u64 deadline = now + 1000ULL * (m->cfg.ttl + m->cfg.grace);
  hash_pair_t *hit = find_name (m, name);
  u32 index;
  if (hit)
    {
      index = hit->key;
      slot_t *s = &m->slots[index];
      deadline = clib_max (deadline, __atomic_load_n (&s->until_ms, __ATOMIC_RELAXED));
      __atomic_store_n (&s->until_ms, deadline, __ATOMIC_RELEASE);
      count (m, renewed);
    }
  else
    {
      if (m->used == m->cfg.capacity)
	{
	  count (m, full);
	  return m->cfg.fallback ? 1 : VNET_API_ERROR_LIMIT_EXCEEDED;
	}
      index = m->free_head;
      publish (m, index, name, deadline);
    }
  address->as_u32 = clib_host_to_net_u32 (m->base + 4 + index);
  *ttl = m->cfg.ttl;
  return 0;
}

static bool
overlap (u32 base, u8 len)
{
  ip_lookup_main_t *lm = &ip4_main.lookup_main;
  ip_interface_address_t *ia;
  pool_foreach (ia, lm->if_address_pool)
    {
      ip4_address_t *addr = ip_interface_address_get_address (lm, ia);
      u32 common = clib_min (ia->address_length, len);
      if (!common || !((clib_net_to_host_u32 (addr->as_u32) ^ base) >> (32 - common)))
	return true;
    }
  return false;
}

static void
destroy (mapping_t *m)
{
  hash_unset (by_table, m->cfg.table_id);
  hash_free (m->by_name);
  vec_free (m->slots);
  vec_free (m->pages);
  vlib_set_simple_counter (&slot_bytes, owner (), m - mappings, 0);
  vec_free (m->filters);
  *m = (mapping_t){};
}

/* Configuration runs under the API worker barrier. Keep revoked leases
   quarantined until they expire, including across disable/re-enable. */
static int
configure (vl_api_mihomo_fakeip_config_t *mp)
{
  config_t *cfg = &mp->pool;
  mapping_t *m = find_mapping (cfg->table_id);
  ip4_address_t addr;
  if (!mp->enable)
    {
      if (!m || !m->enabled)
	return 0;
      if (vlib_get_simple_counter (&pins, m - mappings) !=
	  vlib_get_simple_counter (&unpins, m - mappings))
	return VNET_API_ERROR_INSTANCE_IN_USE;
      addr.as_u32 = clib_host_to_net_u32 (m->base);
      int rv = mihomo_dns_main.core ?
		 mihomo_dns_main.core->fakeip_route (false, m - mappings, cfg->table_id, addr,
						     m->cfg.prefix_len) :
		 0;
      if (rv)
	return rv;
      m->enabled = false;
      if (!m->used)
	destroy (m);
      return 0;
    }

  clib_memcpy (&addr, cfg->base, sizeof (addr));
  u32 base = clib_net_to_host_u32 (addr.as_u32);
  if (cfg->prefix_len < 15 || cfg->prefix_len > 29 || !cfg->capacity || !cfg->ttl ||
      cfg->ttl > 86400 || cfg->grace > 86400 || cfg->resolver_id >= 8 || mp->count > 64 ||
      !addr.as_u8[0] || addr.as_u8[0] >= 224 || addr.as_u8[0] == 127)
    return VNET_API_ERROR_INVALID_VALUE;
  u32 size = 1u << (32 - cfg->prefix_len);
  if ((base & (size - 1)) || cfg->capacity > size - 5 || overlap (base, cfg->prefix_len))
    return VNET_API_ERROR_INVALID_VALUE;
  for (u32 i = 0; i < mp->count; i++)
    if (!mihomo_pattern_valid (mp->filters[i].pattern))
      return VNET_API_ERROR_INVALID_VALUE;
  bool resize = m && (m->base != base || m->cfg.prefix_len != cfg->prefix_len ||
		      m->cfg.capacity != cfg->capacity);
  if (resize && m->used)
    return VNET_API_ERROR_INSTANCE_IN_USE;
  u32 total = cfg->capacity;
  mapping_t *free_pool = 0;
  for (mapping_t *p = mappings; p < mappings + ARRAY_LEN (mappings); p++)
    {
      if (p == m)
	continue;
      if (p->slots && !p->enabled && !p->used)
	destroy (p);
      if (!free_pool && !p->slots)
	free_pool = p;
      total += p->cfg.capacity;
    }
  if (!m)
    m = free_pool;
  if (!m || total > (1u << 18))
    return VNET_API_ERROR_LIMIT_EXCEEDED;
  bool replace = m->enabled && (m->base != base || m->cfg.prefix_len != cfg->prefix_len);
  if (mihomo_dns_main.core && (!m->enabled || replace))
    {
      ip4_address_t old = { .as_u32 = clib_host_to_net_u32 (m->base) };
      if (replace)
	{
	  int rv = mihomo_dns_main.core->fakeip_route (false, m - mappings, cfg->table_id, old,
						       m->cfg.prefix_len);
	  if (rv)
	    return rv;
	}
      int rv = mihomo_dns_main.core->fakeip_route (true, m - mappings, cfg->table_id, addr,
						   cfg->prefix_len);
      if (rv)
	{
	  if (replace)
	    mihomo_dns_main.core->fakeip_route (true, m - mappings, cfg->table_id, old,
						m->cfg.prefix_len);
	  return rv;
	}
    }
  if (resize)
    destroy (m);
  if (!m->slots)
    {
      vec_validate_aligned (m->slots, cfg->capacity - 1, CLIB_CACHE_LINE_BYTES);
      vec_validate_aligned (m->pages, (cfg->capacity - 1) / PAGE_NAMES, CLIB_CACHE_LINE_BYTES);
      vlib_set_simple_counter (&slot_bytes, owner (), m - mappings,
			       vec_mem_size (m->slots) + vec_mem_size (m->pages));
      m->base = base;
      /* Keep the ordinary allocation order while allowing a restored
	 address to be unlinked in constant time, even in a sparse pool. */
      m->free_head = 0;
      for (u32 i = 0; i < cfg->capacity; i++)
	{
	  m->slots[i].prev_free = i - 1;
	  m->slots[i].next_free = i + 1;
	}
      m->slots[cfg->capacity - 1].next_free = ~0u;
      m->by_name = hash_create2 (0, m - mappings, 0, domain_sum, domain_equal, 0, 0);
      hash_set (by_table, cfg->table_id, m - mappings);
    }
  m->cfg = *cfg;
  vec_reset_length (m->filters);
  vec_add (m->filters, mp->filters, mp->count);
  m->enabled = true;
  return 0;
}

static void
vl_api_mihomo_fakeip_config_t_handler (vl_api_mihomo_fakeip_config_t *mp)
{
  vl_api_mihomo_fakeip_config_reply_t *rmp;
  int rv = configure (mp);
  if (!rv)
    {
      u8 index = mihomo_fakeip_mapping_index (mp->pool.table_id);
      dns_intercept_t *cfg;
      vec_foreach (cfg, mihomo_dns_main.interfaces)
	if (cfg->enabled && cfg->fakeip && cfg->table_id == mp->pool.table_id)
	  cfg->mapping_index = index;
    }
  REPLY_MACRO_END (VL_API_MIHOMO_FAKEIP_CONFIG_REPLY);
}

static void
vl_api_mihomo_fakeip_dump_t_handler (vl_api_mihomo_fakeip_dump_t *mp)
{
  vl_api_mihomo_fakeip_details_t *rmp;
  u32 context = mp->context;
  vl_api_registration_t *rp = vl_api_client_index_to_registration (mp->client_index);
  if (!rp)
    return;
  for (mapping_t *m = mappings; m < mappings + ARRAY_LEN (mappings); m++)
    if (m->enabled)
      for (u32 i = 0; i < clib_max (1u, vec_len (m->filters)); i++)
	REPLY_MACRO_DETAILS4_END (VL_API_MIHOMO_FAKEIP_DETAILS, rp, context, ({
				    rmp->pool = m->cfg;
				    rmp->count = vec_len (m->filters);
				    rmp->filter =
				      m->filters && rmp->count ? m->filters[i] : (filter_t){};
				  }));
}

typedef vl_api_mihomo_fakeip_lease_t lease_t;

typedef struct
{
  u32 client_index, context, table_id, cursor;
  int rv;
  bool restore;
  u16 count;
  lease_t leases[64];
} lease_page_t;

static int
read_leases (mapping_t *m, lease_page_t *page)
{
  u32 i = page->cursor;
  page->cursor = 0;
  if (i >= m->cfg.capacity)
    return VNET_API_ERROR_INVALID_VALUE;
  if (!m->used)
    return 0;

  u64 now = now_ms ();
  u32 end = clib_min (i + 1024, m->high_water);
  while (i < end && page->count < ARRAY_LEN (page->leases))
    {
      if (!m->pages[i / PAGE_NAMES].live)
	{
	  i = clib_min (end, (i / PAGE_NAMES + 1) * PAGE_NAMES);
	  continue;
	}
      u32 index = i++;
      slot_t *s = &m->slots[index];
      if (!(__atomic_load_n (&s->state, __ATOMIC_RELAXED) & SLOT_LIVE) || s->until_ms <= now)
	continue;
      lease_t *row = &page->leases[page->count++];
      u32 address = clib_host_to_net_u32 (m->base + 4 + index);
      clib_memcpy (row->address, &address, sizeof (address));
      clib_memcpy (row->name, record (m, index)->name, sizeof (row->name));
      row->remaining_ms = s->until_ms - now;
    }
  if (i < m->high_water)
    page->cursor = i;
  return 0;
}

static bool
canonical (const lease_t *row)
{
  const char *name = (const char *) row->name;
  u32 len = strnlen (name, sizeof (row->name));
  if (!len || len == sizeof (row->name) || name[len - 1] == '.')
    return false;
  u8 wire[255];
  if (!dns_encode_name (name, wire))
    return false;
  for (u32 i = 0; i < sizeof (row->name); i++)
    if ((name[i] >= 'A' && name[i] <= 'Z') || (i > len && name[i]))
      return false;
  return true;
}

/* Sole writer: validate the entire page before publishing any name,
   timer or reverse mapping. Even expired records may still be pinned. */
static int
restore_leases (mapping_t *m, lease_page_t *page)
{
  u32 indices[ARRAY_LEN (page->leases)];
  u64 now = now_ms ();
  for (u32 i = 0; i < page->count; i++)
    {
      lease_t *row = &page->leases[i];
      const char *name = (const char *) row->name;
      u32 address;
      clib_memcpy (&address, row->address, sizeof (address));
      u32 index = clib_net_to_host_u32 (address) - m->base - 4;
      if (index >= m->cfg.capacity || !row->remaining_ms ||
	  row->remaining_ms > (m->cfg.ttl + m->cfg.grace) * 1000 || !canonical (row) ||
	  bypass (m, name))
	return VNET_API_ERROR_INVALID_VALUE;
      for (u32 j = 0; j < i; j++)
	if (indices[j] == index || !strcmp (name, (char *) page->leases[j].name))
	  return VNET_API_ERROR_INVALID_VALUE;
      indices[i] = index;
      hash_pair_t *hit = find_name (m, name);
      slot_t *s = &m->slots[index];
      if (__atomic_load_n (&s->state, __ATOMIC_RELAXED) || hit)
	{
	  if (!hit || hit->key != index || s->until_ms <= now)
	    return VNET_API_ERROR_ENTRY_ALREADY_EXISTS;
	}
    }
  for (u32 i = 0; i < page->count; i++)
    {
      lease_t *row = &page->leases[i];
      if (!__atomic_load_n (&m->slots[indices[i]].state, __ATOMIC_RELAXED))
	publish (m, indices[i], (char *) row->name, now + row->remaining_ms);
    }
  return 0;
}

/* Main enqueues API requests and sends socket replies. The DNS owner
   processes one bounded page per interrupt. No pool pointers cross threads. */
static lease_page_t requests[4];
static u32 submitted, completed, replied;

static void
send_page (lease_page_t *mp)
{
  int rv = mp->rv;
  if (mp->restore)
    {
      vl_api_mihomo_fakeip_restore_reply_t *rmp;
      REPLY_MACRO_END (VL_API_MIHOMO_FAKEIP_RESTORE_REPLY);
    }
  else
    {
      vl_api_mihomo_fakeip_leases_get_reply_t *rmp;
      u32 bytes = mp->count * sizeof (lease_t);
      REPLY_MACRO3_END (VL_API_MIHOMO_FAKEIP_LEASES_GET_REPLY, bytes, ({
			  rmp->next_cursor = rv ? 0 : mp->cursor;
			  rmp->count = mp->count;
			  clib_memcpy (rmp->leases, mp->leases, bytes);
			}));
    }
}

VLIB_NODE_FN (lease_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  if (vm->thread_index == owner ())
    {
      u32 pos = __atomic_load_n (&completed, __ATOMIC_RELAXED);
      if (pos != __atomic_load_n (&submitted, __ATOMIC_ACQUIRE))
	{
	  lease_page_t *page = &requests[pos % ARRAY_LEN (requests)];
	  mapping_t *m = find_mapping (page->table_id);
	  if (!m || !m->enabled)
	    page->rv = VNET_API_ERROR_NO_SUCH_ENTRY;
	  else
	    page->rv = page->restore ? restore_leases (m, page) : read_leases (m, page);
	  __atomic_store_n (&completed, ++pos, __ATOMIC_RELEASE);
	  if (vm->thread_index)
	    vlib_node_set_interrupt_pending (vlib_get_main_by_index (0), node->node_index);
	  if (pos != __atomic_load_n (&submitted, __ATOMIC_ACQUIRE))
	    vlib_node_set_interrupt_pending (vm, node->node_index);
	}
    }
  if (!vm->thread_index)
    while (replied != __atomic_load_n (&completed, __ATOMIC_ACQUIRE))
      {
	send_page (&requests[replied % ARRAY_LEN (requests)]);
	replied++;
      }
  return 0;
}

VLIB_REGISTER_NODE (lease_node, static) = {
  .name = "mihomo-fakeip-leases",
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};

static lease_page_t *
reserve_page (u32 client_index, u32 context, u32 table_id)
{
  u32 pos = __atomic_load_n (&submitted, __ATOMIC_RELAXED);
  if (pos - replied == ARRAY_LEN (requests))
    return 0;
  lease_page_t *page = &requests[pos % ARRAY_LEN (requests)];
  page->client_index = client_index;
  page->context = context;
  page->table_id = table_id;
  return page;
}

static void
submit_page (void)
{
  __atomic_add_fetch (&submitted, 1, __ATOMIC_RELEASE);
  vlib_node_set_interrupt_pending (vlib_get_main_by_index (owner ()), lease_node.index);
}

static void
vl_api_mihomo_fakeip_leases_get_t_handler (vl_api_mihomo_fakeip_leases_get_t *mp)
{
  lease_page_t *page = reserve_page (mp->client_index, mp->context, mp->table_id);
  if (!page)
    {
      vl_api_mihomo_fakeip_leases_get_reply_t *rmp;
      int rv = VNET_API_ERROR_LIMIT_EXCEEDED;
      REPLY_MACRO3_ZERO_END (VL_API_MIHOMO_FAKEIP_LEASES_GET_REPLY, 0, ({}));
      return;
    }
  page->restore = false;
  page->count = 0;
  page->cursor = mp->cursor;
  submit_page ();
}

static void
vl_api_mihomo_fakeip_restore_t_handler (vl_api_mihomo_fakeip_restore_t *mp)
{
  lease_page_t *page = reserve_page (mp->client_index, mp->context, mp->table_id);
  if (!page || !mp->count || mp->count > ARRAY_LEN (page->leases))
    {
      vl_api_mihomo_fakeip_restore_reply_t *rmp;
      int rv = page ? VNET_API_ERROR_INVALID_VALUE : VNET_API_ERROR_LIMIT_EXCEEDED;
      REPLY_MACRO_END (VL_API_MIHOMO_FAKEIP_RESTORE_REPLY);
      return;
    }
  page->restore = true;
  page->count = mp->count;
  clib_memcpy (page->leases, mp->leases, mp->count * sizeof (lease_t));
  submit_page ();
}

#include <mihomo_dns/fakeip/mihomo_fakeip.api.c>

static clib_error_t *
fakeip_api_init (vlib_main_t *vm)
{
  mihomo_dns_main.fakeip_msg_id_base = setup_message_id_table ();
  vl_api_set_msg_thread_safe (vlibapi_get_main (),
			      mihomo_dns_main.fakeip_msg_id_base + VL_API_MIHOMO_FAKEIP_DUMP, 1);
  vl_api_set_msg_thread_safe (vlibapi_get_main (),
			      REPLY_MSG_ID_BASE + VL_API_MIHOMO_FAKEIP_LEASES_GET, 1);
  vl_api_set_msg_thread_safe (vlibapi_get_main (), REPLY_MSG_ID_BASE + VL_API_MIHOMO_FAKEIP_RESTORE,
			      1);
  return 0;
}

VLIB_API_INIT_FUNCTION (fakeip_api_init);

static clib_error_t *
fakeip_start (vlib_main_t *vm)
{
  vec_validate_aligned (flow_pins, vlib_get_thread_main ()->n_vlib_mains - 1,
			CLIB_CACHE_LINE_BYTES);
  /* Private counters survive stats resets. Holds and releases can be on
     different workers. Only the configuration barrier compares totals. */
  vlib_validate_simple_counter (&pins, ARRAY_LEN (mappings) - 1);
  vlib_validate_simple_counter (&unpins, ARRAY_LEN (mappings) - 1);
#define _(name)                                                                                    \
  name.stat_segment_name = "/mihomo/fakeip/" #name;                                                \
  vlib_validate_simple_counter (&name, ARRAY_LEN (mappings) - 1);
  foreach_fakeip_counter (_)
#undef _
    return 0;
}

VLIB_MAIN_LOOP_ENTER_FUNCTION (fakeip_start);
