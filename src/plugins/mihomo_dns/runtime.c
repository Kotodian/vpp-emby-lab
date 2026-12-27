/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_dns/resolver.h>

#include <sys/random.h>

/* Keep recent IDs out of circulation across slot reuse and reconfiguration. */
static int
bootstrap_new_id (bootstrap_worker_t *worker, u16 *id)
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
set_deadline (bootstrap_worker_t *worker, bootstrap_entry_t *entry, f64 deadline)
{
  u32 index = entry - worker->entries;
  bootstrap_group_t *group = &worker->groups[index / uword_bits];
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
      vlib_node_set_interrupt_pending (vlib_get_main (), mihomo_dns_sched_node.index);
    }
  entry->deadline = deadline;
}

/* A lookup owns one cache slot and one absolute timeout across attempts.
   A fresh ID and the selected endpoint bind replies to the current attempt. */
static int
start_attempt (bootstrap_worker_t *worker, bootstrap_entry_t *entry, f64 now)
{
  u32 count = vec_len (bootstrap.endpoints);
  int rv;
  do
    {
      if (entry->attempts)
	entry->upstream = (entry->upstream + 1) % count;
      u32 remaining = count - entry->attempts;
      entry->attempts++;
      bootstrap_transport_t mode = bootstrap.endpoints[entry->upstream].transport;
      bool udp = mode == BOOT_UDP;
      /* HTTP and QUIC already identify each request by its stream. */
      entry->id = 0;
      rv = mode <= BOOT_DOT ? bootstrap_new_id (worker, &entry->id) : 0;
      if (!rv && udp)
	rv = bootstrap_send (vlib_get_main (), entry);
      if (!rv)
	{
	  if (udp)
	    hash_set (worker->by_id, entry->id, entry - worker->entries);
	  set_deadline (worker, entry,
			remaining == 1 ? entry->expires : now + (entry->expires - now) / remaining);
	  if (!udp)
	    bootstrap_stream_queue (worker, entry);
	  return 0;
	}
      worker->send_errors++;
    }
  while (entry->attempts < count);
  return rv;
}

static bool
finish_request (bootstrap_worker_t *worker, bootstrap_entry_t *entry, bool retry)
{
  if (entry->stream)
    {
      bootstrap_stream_remove (worker, entry);
      entry->stream = false;
      entry->next = entry->prev = 0;
    }
  if (bootstrap.endpoints[entry->upstream].transport == BOOT_UDP)
    hash_unset (worker->by_id, entry->id);
  if (retry && entry->attempts < vec_len (bootstrap.endpoints))
    {
      f64 now = vlib_time_now (vlib_get_main ());
      if (now < entry->expires && !start_attempt (worker, entry, now))
	return false;
    }
  worker->pending--;
  return true;
}

static void
release_entry (bootstrap_worker_t *worker, bootstrap_entry_t *entry)
{
  set_deadline (worker, entry, 0);
  hash_unset_mem (worker->by_name, entry->name);
  pool_put (worker->entries, entry);
}

void
bootstrap_expire_entry (bootstrap_worker_t *worker, bootstrap_entry_t *entry)
{
  if (entry->state == MIHOMO_DNS_STATE_PENDING)
    {
      if (!finish_request (worker, entry, true))
	return;
      worker->timeouts++;
    }
  else
    worker->expired++;
  release_entry (worker, entry);
}

static f64
expire_due (bootstrap_worker_t *worker, f64 now, bool reclaim)
{
  f64 next = CLIB_F64_MAX;
  u32 i, slot, processed = 0;
  vec_foreach_index (i, worker->groups)
    {
      bootstrap_group_t *group = &worker->groups[i];
      if (!group->occupied)
	continue;
      if (group->due <= now)
	{
	  group->due = CLIB_F64_MAX;
	  foreach_set_bit_index (slot, group->occupied)
	    {
	      bootstrap_entry_t *entry = pool_elt_at_index (worker->entries, i * uword_bits + slot);
	      /* On a full cache, reclaim one expired slot without running
		 other requests' upstream retries on the caller's path. */
	      if (reclaim && entry->expires <= now)
		{
		  group->due = 0;
		  bootstrap_expire_entry (worker, entry);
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
		  bootstrap_expire_entry (worker, entry);
		  processed++;
		}
	    }
	}
      next = clib_min (next, group->due);
    }
  return next;
}

void
bootstrap_complete (vlib_main_t *vm, bootstrap_worker_t *worker, bootstrap_entry_t *entry,
		    ip4_address_t address, u32 ttl, bool retry)
{
  if (!finish_request (worker, entry, retry))
    return;
  if (!ttl || ttl > 0x7fffffff)
    {
      worker->failed++;
      release_entry (worker, entry);
    }
  else
    {
      entry->address = address;
      entry->state = MIHOMO_DNS_STATE_READY;
      entry->expires = vlib_time_now (vm) + ttl;
      set_deadline (worker, entry, entry->expires);
      worker->resolved++;
    }
}

int
bootstrap_lookup (vlib_main_t *vm, const u8 *name, bool lookup_only, mihomo_dns_result_t *result)
{
  bootstrap_worker_t *worker = &bootstrap.workers[vm->thread_index];
  if (!worker->capacity)
    {
      worker->full++;
      return VNET_API_ERROR_LIMIT_EXCEEDED;
    }

  f64 now = vlib_time_now (vm);
  uword *index = hash_get_mem (worker->by_name, name);
  bootstrap_entry_t *entry = index ? pool_elt_at_index (worker->entries, *index) : 0;
  /* Polling must not advance an intermediate attempt or send a packet. */
  if (entry && entry->expires <= now)
    {
      bootstrap_expire_entry (worker, entry);
      entry = 0;
    }
  if (entry)
    {
      if (!lookup_only)
	{
	  if (entry->state == MIHOMO_DNS_STATE_PENDING)
	    worker->joined++;
	  else
	    worker->hits++;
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
	  worker->full++;
	  return VNET_API_ERROR_LIMIT_EXCEEDED;
	}
      pool_get_zero (worker->entries, entry);
      clib_memcpy (entry->name, name, sizeof (entry->name));
      entry->state = MIHOMO_DNS_STATE_PENDING;
      entry->expires = now + bootstrap.timeout_ms * 1e-3;
      entry->upstream = worker->next_upstream;
      worker->next_upstream = (worker->next_upstream + 1) % vec_len (bootstrap.endpoints);
      int rv = start_attempt (worker, entry, now);
      if (rv)
	{
	  pool_put (worker->entries, entry);
	  return rv;
	}
      hash_set_mem (worker->by_name, entry->name, entry - worker->entries);
      worker->queries++;
      worker->pending++;
      worker->peak = clib_max (worker->peak, pool_elts (worker->entries));
    }
  result->state = entry->state;
  if (entry->state == MIHOMO_DNS_STATE_READY)
    result->address = entry->address;
  result->remaining_ms = (entry->expires - now) * 1000;
  return 0;
}

int
mihomo_dns_resolve (vlib_main_t *vm, const char *name, bool lookup_only,
		    mihomo_dns_result_t *result)
{
  u8 wire[255] = {};
  if (!result)
    return VNET_API_ERROR_INVALID_VALUE;
  *result = (mihomo_dns_result_t){};
  if (!bootstrap.capacity)
    return VNET_API_ERROR_FEATURE_DISABLED;
  if (!vm || vm != vlib_get_main () || !name || !bootstrap_encode_name (name, wire))
    return VNET_API_ERROR_INVALID_VALUE;
  return bootstrap_lookup (vm, wire, lookup_only, result);
}

VLIB_NODE_FN (mihomo_dns_sched_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  bootstrap_worker_t *worker = &bootstrap.workers[vm->thread_index];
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
