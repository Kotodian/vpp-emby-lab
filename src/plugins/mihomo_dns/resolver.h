/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <vnet/vnet.h>
#include <mihomo_dns/route.h>

#define DNS_MAX_UPSTREAMS 8
#define DNS_MAX_PEERS	  (DNS_MAX_UPSTREAMS * DNS_MAX_RESOLVERS)

typedef enum
{
  DNS_UPSTREAM_UDP,
  DNS_UPSTREAM_TCP,
  DNS_UPSTREAM_DOT,
  DNS_UPSTREAM_DOH,
  DNS_UPSTREAM_DOQ,
  DNS_UPSTREAM_DOH3,
} dns_transport_t;

typedef struct
{
  ip4_address_t server;
  dns_transport_t transport;
  u16 port;
  dns_route_t route;
  char hostname[254], path[256];
  /* Preserve the exact API spelling for dumps. */
  u32 table_id;
  u8 group[128];
} dns_endpoint_t;

typedef struct
{
  dns_endpoint_t *endpoints;
  u32 timeout_ms;
} dns_resolver_t;

typedef struct
{
  uword occupied;
  f64 due;
} dns_group_t;

typedef struct
{
  u8 name[255]; /* canonical, length-prefixed DNS labels including root */
  u8 resolver_id, length;
} dns_key_t;

typedef struct
{
  u8 name[255];
} dns_long_name_t;

/* The logical resolver is part of the cache key even when policy or fallback
   switches the upstream. Short names and hit metadata share one cache line. */
typedef struct
{
  f64 deadline; /* Next attempt or cache expiry on the owner wheel */
  f64 expires;	/* Absolute lookup deadline or cache expiry */
  union
  {
    ip4_address_t source;
    ip4_address_t address;
  };
  u16 id, prev, next;
  u8 state, resolver_id, upstream, attempts;
  bool stream;
  u8 fallback;
  union
  {
    u8 inline_name[24];
    u16 long_name_index;
  };
  u32 name_hash;
  u16 hash_next;
  u8 logical_id, name_len;
} dns_entry_t;

STATIC_ASSERT_SIZEOF (dns_entry_t, 64);
STATIC_ASSERT (DNS_MAX_CAPACITY < (1u << 16), "one-based DNS links");

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  dns_entry_t *entries;
  dns_long_name_t *long_names;
  u16 *by_name; /* One-based pool indices, zero ends the chain. */
  uword *by_id;
  dns_group_t *groups;
  f64 wakeup;
  u32 capacity, peak, stream_base, available;
  u16 recent[256];
  u8 cursor, next_upstream[DNS_MAX_RESOLVERS];
  u16 random_ids[128];
} dns_worker_t;
STATIC_ASSERT_OFFSET_OF (dns_worker_t, entries, 0);
STATIC_ASSERT (sizeof (dns_worker_t) % CLIB_CACHE_LINE_BYTES == 0, "worker stride");

#define foreach_dns_counter(_)                                                                     \
  _ (policy_hits)                                                                                  \
  _ (fallback_queries)                                                                             \
  _ (queries)                                                                                      \
  _ (joined)                                                                                       \
  _ (hits)                                                                                         \
  _ (resolved)                                                                                     \
  _ (expired)                                                                                      \
  _ (timeouts)                                                                                     \
  _ (late)                                                                                         \
  _ (invalid)                                                                                      \
  _ (failed)                                                                                       \
  _ (full)                                                                                         \
  _ (send_errors)                                                                                  \
  _ (in_use)                                                                                       \
  _ (pending)                                                                                      \
  _ (waiting)                                                                                      \
  _ (handoff_drops)                                                                                \
  _ (intercepted)                                                                                  \
  _ (replies)                                                                                      \
  _ (servfail)                                                                                     \
  _ (malformed)                                                                                    \
  _ (peak)

typedef struct
{
#define _(name) vlib_simple_counter_main_t name;
  foreach_dns_counter (_)
#undef _
} dns_counters_t;

typedef struct
{
  u32 table_id;
  u8 resolver_id;
  bool fakeip, enabled;
  u8 mapping_index;
} dns_intercept_t;

typedef struct
{
  dns_counters_t counters;
  dns_worker_t *workers;
  dns_intercept_t *interfaces;
  dns_resolver_t resolvers[DNS_MAX_RESOLVERS];
  u16 msg_id_base, fakeip_msg_id_base;
  bool datagrams;
  u32 capacity, owners;
  const mihomo_dns_core_t *core;
  bool transport_supported[DNS_UPSTREAM_DOH3 + 1];
} dns_main_t;

int dns_intercept_set (u32 sw_if_index, bool enable, u32 table_id, u8 resolver_id, bool fakeip);
void dns_intercept_finish (u32 slot, ip4_address_t address, u32 ttl, u8 rcode);
void dns_intercept_flush (u8 changed);
extern dns_main_t mihomo_dns_main;
extern vlib_node_registration_t mihomo_dns_sched_node;

/* Configuration can also update a stopped owner under the worker barrier. */
#define dns_count(worker, name)                                                                    \
  vlib_increment_simple_counter (&mihomo_dns_main.counters.name,                                   \
				 (worker) - mihomo_dns_main.workers, 0, 1)
#define dns_set(worker, name, value)                                                               \
  vlib_set_simple_counter (&mihomo_dns_main.counters.name, (worker) - mihomo_dns_main.workers, 0,  \
			   value)

static inline u32
dns_peer_index (u8 resolver_id, u8 upstream)
{
  return resolver_id * DNS_MAX_UPSTREAMS + upstream;
}

static inline const u8 *
dns_entry_name (const dns_worker_t *worker, const dns_entry_t *entry)
{
  return entry->name_len <= sizeof (entry->inline_name) ?
	   entry->inline_name :
	   pool_elt_at_index (worker->long_names, entry->long_name_index)->name;
}

static inline void
dns_free_name (dns_worker_t *worker, const dns_entry_t *entry)
{
  if (entry->name_len > sizeof (entry->inline_name))
    pool_put_index (worker->long_names, entry->long_name_index);
}

static inline dns_endpoint_t *
dns_entry_endpoint (const dns_entry_t *entry)
{
  return &mihomo_dns_main.resolvers[entry->resolver_id].endpoints[entry->upstream];
}

/* Return the dotted length including the terminator. */
static inline u32
dns_key_to_name (const dns_key_t *key, char *name)
{
  u32 i = 0;
  while (key->name[i])
    {
      u32 len = key->name[i];
      if (i)
	name[i - 1] = '.';
      clib_memcpy_fast (name + i, key->name + i + 1, len);
      i += len + 1;
    }
  name[i - 1] = 0;
  return i;
}

static inline u8
dns_label_char (u8 c)
{
  if (c >= 'A' && c <= 'Z')
    c += 'a' - 'A';
  return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ? c : 0;
}

u8 dns_encode_name (const char *name, u8 *wire);
int dns_channels_configure (u32 owners, dns_resolver_t *resolvers, bool datagrams, u8 changed);
void dns_stream_queue (dns_worker_t *worker, dns_entry_t *entry);
void dns_stream_remove (dns_worker_t *worker, dns_entry_t *entry);

void dns_expire_entry (dns_worker_t *worker, dns_entry_t *entry);
int dns_send (vlib_main_t *vm, dns_entry_t *entry);
u32 dns_query (const dns_worker_t *worker, const dns_entry_t *entry, u8 *msg);
void dns_receive (vlib_main_t *vm, dns_worker_t *worker, ip4_address_t local, const u8 *msg,
		  u32 size, dns_entry_t *stream, u64 peers, u32 age);
void dns_complete (vlib_main_t *vm, dns_worker_t *worker, dns_entry_t *entry, ip4_address_t address,
		   u32 ttl, u8 rcode, bool retry);
int dns_lookup (vlib_main_t *vm, const dns_key_t *key, bool lookup_only,
		mihomo_dns_result_t *result, u32 *slot);
int dns_configure (dns_resolver_t *resolvers, u32 capacity);
void dns_flush (dns_worker_t *worker, u8 changed);
static_always_inline u32
dns_owner_thread (u32 index)
{
  return vlib_num_workers () ? vlib_get_worker_thread_index (index) : 0;
}
