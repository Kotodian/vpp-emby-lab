/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_dns/policy.h>
#include <dns/dns_packet.h>

#include <sys/random.h>

/* Keep recent IDs out of circulation across slot reuse and reconfiguration. */
static int
dns_new_id (dns_worker_t *worker, u16 *id)
{
  for (int attempt = 0; attempt < 8; attempt++)
    {
      if (!worker->available)
	{
	  if (getrandom (worker->random_ids, sizeof (worker->random_ids), GRND_NONBLOCK) !=
	      sizeof (worker->random_ids))
	    return VNET_API_ERROR_SYSCALL_ERROR_1;
	  worker->available = ARRAY_LEN (worker->random_ids);
	}
      u16 candidate = worker->random_ids[--worker->available];
      u32 i;
      for (i = 0; i < ARRAY_LEN (worker->recent); i++)
	if (worker->recent[i] == candidate)
	  break;
      if (i == ARRAY_LEN (worker->recent) &&
	  (!worker->by_id || !hash_get (worker->by_id, candidate)))
	{
	  worker->recent[worker->cursor++] = candidate;
	  *id = candidate;
	  return 0;
	}
    }
  return VNET_API_ERROR_LIMIT_EXCEEDED;
}

/* One SCHED timer per owner. A group's lower bound may be stale after a
   removal or extension. Only revisit its live slots when that bound is due. */
static void
set_deadline (dns_worker_t *worker, dns_entry_t *entry, f64 deadline)
{
  u32 index = entry - worker->entries;
  dns_group_t *group = &worker->groups[index / uword_bits];
  uword bit = (uword) 1 << (index % uword_bits);
  if (entry->deadline == group->due && entry->deadline)
    group->due = 0; /* Recompute the previous minimum on the next dispatch. */
  if (deadline)
    {
      if (!group->occupied || deadline < group->due)
	group->due = deadline;
      group->occupied |= bit;
    }
  else
    group->occupied &= ~bit;

  /* A zero wakeup means SCHED is running or already interrupted. */
  if (worker->wakeup &&
      ((deadline && deadline < worker->wakeup) || entry->deadline == worker->wakeup))
    {
      worker->wakeup = 0;
      /* Reconfiguration runs under the barrier on main. Only the owning
	 VM may cancel its old SCHED timer and compute the next deadline. */
      vlib_main_t *owner = vlib_get_main_by_index (worker - mihomo_dns_main.workers);
      vlib_node_set_interrupt_pending (owner, mihomo_dns_sched_node.index);
    }
  entry->deadline = deadline;
}

/* A lookup owns one cache slot and one absolute timeout across attempts.
   A fresh ID and the selected endpoint bind replies to the current attempt. */
static int
start_attempt (dns_worker_t *worker, dns_entry_t *entry, f64 now)
{
  u32 count = vec_len (mihomo_dns_main.resolvers[entry->resolver_id].endpoints);
  int rv;
  do
    {
      if (entry->attempts)
	entry->upstream = (entry->upstream + 1) % count;
      /* Reserve a share of the original deadline for the backup group. */
      u32 remaining = count - entry->attempts;
      if (entry->fallback)
	remaining += vec_len (mihomo_dns_main.resolvers[entry->fallback].endpoints);
      entry->attempts++;
      dns_transport_t mode = dns_entry_endpoint (entry)->transport;
      bool udp = mode == DNS_UPSTREAM_UDP;
      /* HTTP and QUIC already identify each request by its stream. */
      entry->id = 0;
      rv = mode <= DNS_UPSTREAM_DOT ? dns_new_id (worker, &entry->id) : 0;
      if (!rv && udp)
	rv = dns_send (vlib_get_main (), entry);
      if (!rv)
	{
	  if (udp)
	    hash_set (worker->by_id, entry->id, entry - worker->entries);
	  set_deadline (worker, entry,
			remaining == 1 ? entry->expires : now + (entry->expires - now) / remaining);
	  if (!udp)
	    dns_stream_queue (worker, entry);
	  return 0;
	}
      dns_count (worker, send_errors);
    }
  while (entry->attempts < count);
  return rv;
}

static int
start_group (dns_worker_t *worker, dns_entry_t *entry, f64 now)
{
  u8 *cursor = &worker->next_upstream[entry->resolver_id];
  entry->upstream = *cursor;
  *cursor = (*cursor + 1) % vec_len (mihomo_dns_main.resolvers[entry->resolver_id].endpoints);
  entry->attempts = 0;
  return start_attempt (worker, entry, now);
}

static int
start_fallback (dns_worker_t *worker, dns_entry_t *entry, f64 now)
{
  entry->resolver_id = entry->fallback;
  entry->fallback = 0;
  dns_count (worker, fallback_queries);
  return start_group (worker, entry, now);
}

static inline void
pending_done (dns_worker_t *worker)
{
  vlib_decrement_simple_counter (&mihomo_dns_main.counters.pending,
				 worker - mihomo_dns_main.workers, 0, 1);
}

static bool
finish_request (dns_worker_t *worker, dns_entry_t *entry, bool retry, bool fallback)
{
  if (entry->stream)
    {
      dns_stream_remove (worker, entry);
      entry->stream = false;
      entry->next = entry->prev = 0;
    }
  if (dns_entry_endpoint (entry)->transport == DNS_UPSTREAM_UDP)
    hash_unset (worker->by_id, entry->id);
  if (retry && entry->attempts < vec_len (mihomo_dns_main.resolvers[entry->resolver_id].endpoints))
    {
      f64 now = vlib_time_now (vlib_get_main ());
      if (now < entry->expires && !start_attempt (worker, entry, now))
	return false;
    }
  if (fallback && entry->fallback)
    {
      f64 now = vlib_time_now (vlib_get_main ());
      if (now < entry->expires && !start_fallback (worker, entry, now))
	return false;
    }
  pending_done (worker);
  return true;
}

/* Each worker owns a bounded fixed pool. A power-of-two vector of short
   links avoids a second full-sized key and dynamic hash growth on insert. */
static inline u16 *
name_bucket (dns_worker_t *worker, u32 hash)
{
  return &worker->by_name[hash & (vec_len (worker->by_name) - 1)];
}

static inline dns_entry_t *
find_entry (dns_worker_t *worker, const dns_key_t *key, u32 hash)
{
  u16 link = *name_bucket (worker, hash);
  while (link)
    {
      dns_entry_t *entry = pool_elt_at_index (worker->entries, link - 1);
      if (entry->name_hash == hash && entry->logical_id == key->resolver_id &&
	  entry->name_len == key->length &&
	  !memcmp (dns_entry_name (worker, entry), key->name, key->length))
	return entry;
      link = entry->hash_next;
    }
  return 0;
}

static void
release_entry (dns_worker_t *worker, dns_entry_t *entry)
{
  set_deadline (worker, entry, 0);
  u16 *link = name_bucket (worker, entry->name_hash);
  while (*link != 1 + (entry - worker->entries))
    link = &pool_elt_at_index (worker->entries, *link - 1)->hash_next;
  *link = entry->hash_next;
  dns_free_name (worker, entry);
  pool_put (worker->entries, entry);
  dns_set (worker, in_use, pool_elts (worker->entries));
}

/* The configuration barrier has already retired changed stream queues. */
void
dns_flush (dns_worker_t *worker, u8 changed)
{
  u32 i, slot;
  vec_foreach_index (i, worker->groups)
    {
      uword occupied = worker->groups[i].occupied;
      foreach_set_bit_index (slot, occupied)
	{
	  dns_entry_t *entry = pool_elt_at_index (worker->entries, i * uword_bits + slot);
	  if (!(changed & (1 << entry->resolver_id)))
	    continue;
	  if (entry->state == MIHOMO_DNS_STATE_PENDING)
	    {
	      if (dns_entry_endpoint (entry)->transport == DNS_UPSTREAM_UDP)
		hash_unset (worker->by_id, entry->id);
	      pending_done (worker);
	    }
	  release_entry (worker, entry);
	}
    }
  foreach_set_bit_index (i, changed)
    worker->next_upstream[i] = 0;
}

/* Notify every consumer on the owner before releasing or reusing the slot. */
static void
notify_waiters (dns_worker_t *worker, dns_entry_t *entry, ip4_address_t address, u32 ttl, u8 rcode)
{
  u32 thread = worker - mihomo_dns_main.workers;
  u32 slot = entry - worker->entries;
  if (mihomo_dns_main.core)
    mihomo_dns_main.core->slot_done (
      thread, slot, ttl && ttl <= 0x7fffffff && !rcode ? address : (ip4_address_t) {});
  if (thread == dns_owner_thread (0))
    dns_intercept_finish (slot, address, ttl, rcode);
}

void
dns_expire_entry (dns_worker_t *worker, dns_entry_t *entry)
{
  if (entry->state == MIHOMO_DNS_STATE_PENDING)
    {
      if (!finish_request (worker, entry, true, true))
	return;
      notify_waiters (worker, entry, (ip4_address_t) {}, 0, DNS_RCODE_SERVER_FAILURE);
      dns_count (worker, timeouts);
    }
  else
    dns_count (worker, expired);
  release_entry (worker, entry);
}

static f64
expire_due (dns_worker_t *worker, f64 now, bool reclaim)
{
  f64 next = CLIB_F64_MAX;
  u32 i, slot, processed = 0;
  vec_foreach_index (i, worker->groups)
    {
      dns_group_t *group = &worker->groups[i];
      if (!group->occupied)
	continue;
      if (group->due <= now)
	{
	  group->due = CLIB_F64_MAX;
	  foreach_set_bit_index (slot, group->occupied)
	    {
	      dns_entry_t *entry = pool_elt_at_index (worker->entries, i * uword_bits + slot);
	      /* On a full cache, reclaim one expired slot without running
		 other requests' upstream retries on the caller's path. */
	      if (reclaim && entry->expires <= now)
		{
		  group->due = 0;
		  dns_expire_entry (worker, entry);
		  return 0;
		}
	      if (reclaim || entry->deadline > now)
		group->due = clib_min (group->due, entry->deadline);
	      else if (processed == VLIB_FRAME_SIZE)
		{
		  group->due = 0;
		  return 0;
		}
	      else
		{
		  dns_expire_entry (worker, entry);
		  processed++;
		}
	    }
	}
      next = clib_min (next, group->due);
    }
  return next;
}

void
dns_complete (vlib_main_t *vm, dns_worker_t *worker, dns_entry_t *entry, ip4_address_t address,
	      u32 ttl, u8 rcode, bool retry)
{
  if (!finish_request (worker, entry, retry, retry || rcode || !address.as_u32))
    return;
  notify_waiters (worker, entry, address, ttl, retry ? DNS_RCODE_SERVER_FAILURE : rcode);
  if (!ttl || ttl > 0x7fffffff)
    {
      dns_count (worker, failed);
      release_entry (worker, entry);
    }
  else
    {
      entry->address = address;
      entry->state = MIHOMO_DNS_STATE_READY;
      entry->expires = vlib_time_now (vm) + ttl;
      set_deadline (worker, entry, entry->expires);
      dns_count (worker, resolved);
    }
}

int
dns_lookup (vlib_main_t *vm, const dns_key_t *key, bool lookup_only, mihomo_dns_result_t *result,
	    u32 *slot)
{
  if (!mihomo_dns_main.capacity)
    return VNET_API_ERROR_FEATURE_DISABLED;
  if (key->resolver_id >= DNS_MAX_RESOLVERS ||
      !mihomo_dns_main.resolvers[key->resolver_id].endpoints)
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  dns_worker_t *worker = &mihomo_dns_main.workers[vm->thread_index];
  if (!worker->capacity)
    {
      dns_count (worker, full);
      return VNET_API_ERROR_LIMIT_EXCEEDED;
    }

  f64 now = vlib_time_now (vm);
  u32 hash = hash_memory ((void *) key->name, key->length, key->resolver_id);
  dns_entry_t *entry = find_entry (worker, key, hash);
  /* Polling must not advance an intermediate attempt or send a packet. */
  if (entry && entry->expires <= now)
    {
      dns_expire_entry (worker, entry);
      entry = 0;
    }
  if (entry)
    {
      if (!lookup_only)
	{
	  if (entry->state == MIHOMO_DNS_STATE_PENDING)
	    dns_count (worker, joined);
	  else
	    dns_count (worker, hits);
	}
    }
  else
    {
      if (lookup_only)
	return 0;
      /* A new name can need an expired slot before SCHED dispatch. */
      if (pool_elts (worker->entries) == worker->capacity && worker->wakeup <= now)
	expire_due (worker, now, true);
      if (pool_elts (worker->entries) == worker->capacity)
	{
	  dns_count (worker, full);
	  return VNET_API_ERROR_LIMIT_EXCEEDED;
	}
      pool_get_zero (worker->entries, entry);
      entry->resolver_id = key->resolver_id;
      entry->logical_id = key->resolver_id;
      entry->name_hash = hash;
      entry->name_len = key->length;
      if (key->length <= sizeof (entry->inline_name))
	clib_memcpy_fast (entry->inline_name, key->name, key->length);
      else
	{
	  dns_long_name_t *record;
	  pool_get (worker->long_names, record);
	  entry->long_name_index = record - worker->long_names;
	  clib_memcpy_fast (record->name, key->name, key->length);
	}
      if (dns_policy.dependencies)
	dns_policy_select (worker, entry, key);
      const dns_resolver_t *resolver = &mihomo_dns_main.resolvers[entry->resolver_id];
      entry->state = MIHOMO_DNS_STATE_PENDING;
      entry->expires = now + resolver->timeout_ms * 1e-3;
      int rv = start_group (worker, entry, now);
      if (rv && entry->fallback)
	rv = start_fallback (worker, entry, now);
      if (rv)
	{
	  dns_free_name (worker, entry);
	  pool_put (worker->entries, entry);
	  return rv;
	}
      u16 *head = name_bucket (worker, hash);
      entry->hash_next = *head;
      *head = 1 + (entry - worker->entries);
      dns_count (worker, queries);
      dns_count (worker, pending);
      dns_set (worker, in_use, pool_elts (worker->entries));
      if (pool_elts (worker->entries) > worker->peak)
	{
	  worker->peak = pool_elts (worker->entries);
	  dns_set (worker, peak, worker->peak);
	}
    }
  if (slot)
    *slot = entry - worker->entries;
  result->state = entry->state;
  if (entry->state == MIHOMO_DNS_STATE_READY)
    result->address = entry->address;
  result->remaining_ms = (entry->expires - now) * 1000;
  return 0;
}

static_always_inline int
resolve_name (vlib_main_t *vm, u8 resolver_id, const char *name, bool lookup_only,
	      mihomo_dns_result_t *result, u32 *slot)
{
  dns_key_t key;
  if (!result)
    return VNET_API_ERROR_INVALID_VALUE;
  *result = (mihomo_dns_result_t) {};
  if (!vm || vm != vlib_get_main () || !name)
    return VNET_API_ERROR_INVALID_VALUE;
  key.resolver_id = resolver_id;
  key.length = dns_encode_name (name, key.name);
  if (!key.length)
    return VNET_API_ERROR_INVALID_VALUE;
  return dns_lookup (vm, &key, lookup_only, result, slot);
}

int
mihomo_dns_resolve_slot (vlib_main_t *vm, u8 resolver_id, const char *name,
			 mihomo_dns_result_t *result, u32 *slot)
{
  return resolve_name (vm, resolver_id, name, false, result, slot);
}

int
mihomo_dns_resolve_in (vlib_main_t *vm, u8 resolver_id, const char *name, bool lookup_only,
		       mihomo_dns_result_t *result)
{
  return resolve_name (vm, resolver_id, name, lookup_only, result, 0);
}

int
mihomo_dns_resolve (vlib_main_t *vm, const char *name, bool lookup_only,
		    mihomo_dns_result_t *result)
{
  return mihomo_dns_resolve_in (vm, 0, name, lookup_only, result);
}

VLIB_NODE_FN (mihomo_dns_sched_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  dns_worker_t *worker = &mihomo_dns_main.workers[vm->thread_index];
  if (!worker->capacity)
    return 0;
  worker->wakeup = 0;
  f64 now = vlib_time_now (vm);
  worker->wakeup = expire_due (worker, now, false);
  if (!worker->wakeup)
    vlib_node_set_interrupt_pending (vm, node->node_index);
  else if (worker->wakeup != CLIB_F64_MAX)
    vlib_node_schedule (vm, node->node_index, worker->wakeup - now);
  return 0;
}

VLIB_REGISTER_NODE (mihomo_dns_sched_node) = {
  .name = "mihomo-dns-sched",
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};
