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
      if (i == ARRAY_LEN (worker->recent) && !hash_get (worker->by_id, candidate))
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

static void
finish_request (bootstrap_worker_t *worker, bootstrap_entry_t *entry)
{
  if (entry->stream)
    bootstrap_stream_remove (worker, entry);
  hash_unset (worker->by_id, entry->id);
  worker->pending--;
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
      finish_request (worker, entry);
      worker->timeouts++;
    }
  else
    worker->expired++;
  release_entry (worker, entry);
}

static f64
expire_due (bootstrap_worker_t *worker, f64 now)
{
  f64 next = CLIB_F64_MAX;
  u32 i, slot;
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
	      if (entry->deadline <= now)
		bootstrap_expire_entry (worker, entry);
	      else
		group->due = clib_min (group->due, entry->deadline);
	    }
	}
      next = clib_min (next, group->due);
    }
  return next;
}

bootstrap_entry_t *
bootstrap_pending (bootstrap_worker_t *worker, u16 id, ip4_address_t source, const u8 *name,
		   f64 now)
{
  uword *index = hash_get (worker->by_id, id);
  if (index)
    {
      bootstrap_entry_t *entry = pool_elt_at_index (worker->entries, *index);
      if (entry->source.as_u32 == source.as_u32 && !strcmp ((char *) name, (char *) entry->name))
	{
	  if (entry->deadline > now)
	    return entry;
	  bootstrap_expire_entry (worker, entry);
	}
    }
  worker->late++;
  return 0;
}

void
bootstrap_complete (vlib_main_t *vm, bootstrap_worker_t *worker, bootstrap_entry_t *entry,
		    ip4_address_t address, u32 ttl)
{
  finish_request (worker, entry);
  if (!ttl || ttl > 0x7fffffff)
    {
      worker->failed++;
      release_entry (worker, entry);
    }
  else
    {
      entry->address = address;
      entry->state = MIHOMO_DNS_STATE_READY;
      set_deadline (worker, entry, vlib_time_now (vm) + ttl);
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
  if (entry && entry->deadline <= now)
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
	expire_due (worker, now);
      if (pool_elts (worker->entries) == worker->capacity)
	{
	  worker->full++;
	  return VNET_API_ERROR_LIMIT_EXCEEDED;
	}
      pool_get_zero (worker->entries, entry);
      clib_memcpy (entry->name, name, sizeof (entry->name));
      int rv = bootstrap_new_id (worker, &entry->id);
      if (!rv && bootstrap.endpoint.transport == BOOT_UDP)
	rv = bootstrap_send (vm, entry);
      if (rv)
	{
	  pool_put (worker->entries, entry);
	  worker->send_errors++;
	  return rv;
	}
      entry->state = MIHOMO_DNS_STATE_PENDING;
      hash_set_mem (worker->by_name, entry->name, entry - worker->entries);
      hash_set (worker->by_id, entry->id, entry - worker->entries);
      set_deadline (worker, entry, now + bootstrap.timeout_ms * 1e-3);
      if (bootstrap.endpoint.transport != BOOT_UDP)
	bootstrap_stream_queue (worker, entry);
      worker->queries++;
      worker->pending++;
      worker->peak = clib_max (worker->peak, pool_elts (worker->entries));
    }
  result->state = entry->state;
  result->address = entry->address;
  result->remaining_ms = (entry->deadline - now) * 1000;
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
  worker->wakeup = expire_due (worker, now);
  if (worker->wakeup != CLIB_F64_MAX)
    vlib_node_schedule (vm, node->node_index, worker->wakeup - now);
  return 0;
}

VLIB_REGISTER_NODE (mihomo_dns_sched_node) = {
  .name = "mihomo-dns-sched",
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};
