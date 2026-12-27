/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_dns/fakeip/fakeip.h>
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
  char name[254];
} name_record_t;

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
  u32 next_unused, free_head;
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
static vlib_node_registration_t expiry_node, release_node;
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

int
mihomo_fakeip_hold (u32 table_id, ip4_address_t address, mihomo_fakeip_result_t *out)
{
  mapping_t *m = find_mapping (table_id);
  if (!m || !m->enabled || !out)
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  u32 index = clib_net_to_host_u32 (address.as_u32) - m->base - 4;
  if (index >= m->cfg.capacity)
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  slot_t *s = &m->slots[index];
  u32 state = __atomic_load_n (&s->state, __ATOMIC_ACQUIRE);
  for (int retry = 0; retry < 8; retry++)
    {
      if (!(state & SLOT_LIVE) || (state & REF_MASK) == REF_MASK)
	break;
      if (!__atomic_compare_exchange_n (&s->state, &state, state + 1, false, __ATOMIC_ACQUIRE,
					__ATOMIC_ACQUIRE))
	continue;
      count (m, pins);
      u64 handle = 1 + (((m - mappings) << 24) | index);
      if (__atomic_load_n (&s->until_ms, __ATOMIC_ACQUIRE) <= now_ms ())
	{
	  mihomo_fakeip_release (handle);
	  break;
	}
      out->handle = handle;
      out->resolver_id = m->cfg.resolver_id;
      clib_memcpy (out->name, record (m, index)->name, sizeof (out->name));
      return 0;
    }
  return VNET_API_ERROR_NO_SUCH_ENTRY;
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
matches (const char *name, const char *pattern)
{
  bool inclusive = pattern[0] == '+';
  bool suffix = inclusive || pattern[0] == '.';
  pattern += inclusive ? 2 : suffix;
  const char *end = name + strlen (name);
  const char *last = pattern + strlen (pattern);
  /* Match right to left so each '*' consumes exactly one nonempty label. */
  while (true)
    {
      const char *label = end;
      const char *part = last;
      while (label > name && label[-1] != '.')
	label--;
      while (part > pattern && part[-1] != '.')
	part--;
      if (end == label ||
	  (*part != '*' && (end - label != last - part || strncasecmp (label, part, last - part))))
	return false;
      if (part == pattern)
	return label == name ? inclusive || !suffix : suffix;
      if (label == name)
	return false;
      end = label - 1;
      last = part - 1;
    }
}

static bool
bypass (mapping_t *m, const char *name)
{
  filter_t *filter;
  vec_foreach (filter, m->filters)
    if (matches (name, (char *) filter->pattern))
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
  s->next_free = m->free_head;
  m->free_head = index;
  u32 used = __atomic_sub_fetch (&m->used, 1, __ATOMIC_RELEASE);
  vlib_set_simple_counter (&in_use, owner (), m - mappings, used);
  count (m, expired);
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

int
mihomo_fakeip_allocate (u32 table_id, const char *name, ip4_address_t *address, u32 *ttl)
{
  mapping_t *m = find_mapping (table_id);
  if (!m || !m->enabled || vlib_get_thread_index () != owner ())
    return VNET_API_ERROR_FEATURE_DISABLED;
  if (!name || !name[0] || strnlen (name, 254) == 254 || !address || !ttl)
    return VNET_API_ERROR_INVALID_VALUE;
  if (bypass (m, name))
    {
      count (m, filtered);
      return 1;
    }
  u64 now = now_ms ();
  u64 deadline = now + 1000ULL * (m->cfg.ttl + m->cfg.grace);
  clib_memcpy (probe_name, name, strlen (name) + 1);
  hash_pair_t *hit = hash_get_pair (m->by_name, ~0u);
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
      if (m->free_head != ~0u)
	{
	  index = m->free_head;
	  m->free_head = m->slots[index].next_free;
	}
      else
	index = m->next_unused++;
      slot_t *s = &m->slots[index];
      name_page_t *page = &m->pages[index / PAGE_NAMES];
      if (!page->live++)
	{
	  u32 count = clib_min (PAGE_NAMES, m->cfg.capacity - (index / PAGE_NAMES) * PAGE_NAMES);
	  vec_validate_aligned (page->records, count - 1, CLIB_CACHE_LINE_BYTES);
	  m->page_bytes += vec_mem_size (page->records);
	  vlib_set_simple_counter (&name_bytes, owner (), m - mappings, m->page_bytes);
	}
      char *key = record (m, index)->name;
      clib_memset (key, 0, 254);
      clib_memcpy (key, name, strlen (name));
      hash_set1 (m->by_name, index);
      arm (m, index, deadline);
      __atomic_store_n (&s->until_ms, deadline, __ATOMIC_RELAXED);
      __atomic_store_n (&s->state, SLOT_LIVE, __ATOMIC_RELEASE);
      u32 used = __atomic_add_fetch (&m->used, 1, __ATOMIC_RELEASE);
      vlib_set_simple_counter (&in_use, owner (), m - mappings, used);
      count (m, allocated);
    }
  address->as_u32 = clib_host_to_net_u32 (m->base + 4 + index);
  *ttl = m->cfg.ttl;
  return 0;
}

static bool
valid_filter (const u8 *pattern)
{
  u32 length = strnlen ((const char *) pattern, 256);
  if (!length || length == 256)
    return false;
  for (u32 i = length + 1; i < 256; i++)
    if (pattern[i])
      return false;
  u32 start = 0;
  if (*pattern == '+')
    {
      if (pattern[1] != '.')
	return false;
      start++;
    }
  if (pattern[start] == '.')
    start++;
  if (length - start > 253)
    return false;
  for (u32 i = start; i <= length; i++)
    {
      u8 c = pattern[i];
      if (!c || c == '.')
	{
	  if (i == start || i - start > 63 || pattern[start] == '-' || pattern[i - 1] == '-')
	    return false;
	  start = i + 1;
	}
      else if (c == '*' && i == start && (!pattern[i + 1] || pattern[i + 1] == '.'))
	continue;
      else if (!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') &&
	       c != '-')
	return false;
    }
  return true;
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
      int rv = mihomo_dns_main.fakeip_route ?
		 mihomo_dns_main.fakeip_route (false, cfg->table_id, addr, m->cfg.prefix_len) :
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
    if (!valid_filter (mp->filters[i].pattern))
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
  if (mihomo_dns_main.fakeip_route && (!m->enabled || replace))
    {
      ip4_address_t old = { .as_u32 = clib_host_to_net_u32 (m->base) };
      if (replace)
	{
	  int rv = mihomo_dns_main.fakeip_route (false, cfg->table_id, old, m->cfg.prefix_len);
	  if (rv)
	    return rv;
	}
      int rv = mihomo_dns_main.fakeip_route (true, cfg->table_id, addr, cfg->prefix_len);
      if (rv)
	{
	  if (replace)
	    mihomo_dns_main.fakeip_route (true, cfg->table_id, old, m->cfg.prefix_len);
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
      m->free_head = ~0u;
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

#include <mihomo_dns/fakeip/mihomo_fakeip.api.c>

static clib_error_t *
fakeip_api_init (vlib_main_t *vm)
{
  mihomo_dns_main.fakeip_msg_id_base = setup_message_id_table ();
  vl_api_set_msg_thread_safe (vlibapi_get_main (),
			      mihomo_dns_main.fakeip_msg_id_base + VL_API_MIHOMO_FAKEIP_DUMP, 1);
  return 0;
}

VLIB_API_INIT_FUNCTION (fakeip_api_init);

static clib_error_t *
fakeip_start (vlib_main_t *vm)
{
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
