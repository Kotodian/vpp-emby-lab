/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_dns/resolver.h>

bool
bootstrap_encode_name (const char *name, u8 *wire)
{
  u32 len = strnlen (name, 254);
  if (!len || len == 254)
    return false;
  if (name[len - 1] == '.')
    len--;
  u32 start = 0;
  for (u32 i = 0; i <= len; i++)
    {
      if (i == len || name[i] == '.')
	{
	  if (i == start || i - start > 63 || name[start] == '-' || name[i - 1] == '-')
	    return false;
	  wire[start] = i - start;
	  start = i + 1;
	  continue;
	}
      u8 c = dns_lower (name[i]);
      if (!(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-')
	return false;
      wire[i + 1] = c;
    }
  wire[len + 1] = 0;
  return true;
}

/* The wheel processes its current slot on the next tick. Round the
   absolute deadline up, accounting for that slot. Keep each interval
   within half a revolution of the outer ring, even across a carry. */
static u32
timer_ticks (bootstrap_worker_t *worker, f64 deadline)
{
  f64 ticks = (deadline - worker->wheel->last_run_time) / BOOTSTRAP_TICK;
  return (u32) clib_clamp (__builtin_ceil (ticks) - 1, 1.0, (f64) (1 << 23));
}

static void
start_timer (bootstrap_worker_t *worker, bootstrap_entry_t *entry)
{
  /* Timer ID zero leaves the expired user handle equal to the pool index. */
  entry->timer = tw_timer_start_4t_3w_256sl (worker->wheel, entry - worker->entries, 0,
					     timer_ticks (worker, entry->deadline));
}

static void
finish_request (bootstrap_worker_t *worker, bootstrap_entry_t *entry)
{
  hash_unset (worker->by_id, entry->id);
  worker->pending--;
}

static void
release_entry (bootstrap_worker_t *worker, bootstrap_entry_t *entry)
{
  hash_unset_mem (worker->by_name, entry->name);
  pool_put (worker->entries, entry);
}

static void
expire_entry (bootstrap_worker_t *worker, bootstrap_entry_t *entry)
{
  if (entry->state == MIHOMO_DNS_PENDING)
    {
      finish_request (worker, entry);
      worker->timeouts++;
    }
  else
    worker->expired++;
  release_entry (worker, entry);
}

/* A lookup or packet can reach its precise deadline before wheel dispatch. */
void
bootstrap_timeout (bootstrap_worker_t *worker, bootstrap_entry_t *entry)
{
  tw_timer_stop_4t_3w_256sl (worker->wheel, entry->timer);
  expire_entry (worker, entry);
}

static void
advance_timers (bootstrap_worker_t *worker, f64 now)
{
  tw_timer_wheel_4t_3w_256sl_t *wheel = worker->wheel;
  if (!pool_elts (worker->entries))
    {
      /* No elapsed idle ticks to replay on the first new request. */
      wheel->last_run_time = now;
      wheel->next_run_time = now + BOOTSTRAP_TICK;
      return;
    }

  u32 *expired;
  if (PREDICT_FALSE (now - wheel->last_run_time > 1.0))
    {
      /* A suspended worker could otherwise replay unbounded empty ticks.
	 Rebase the live timers in place after a long scheduling pause. */
      wheel->last_run_time = now;
      wheel->next_run_time = now + BOOTSTRAP_TICK;
      bootstrap_entry_t *entry;
      vec_reset_length (wheel->expired_timer_handles);
      pool_foreach (entry, worker->entries)
	{
	  if (entry->deadline <= now)
	    {
	      tw_timer_stop_4t_3w_256sl (wheel, entry->timer);
	      vec_add1 (wheel->expired_timer_handles, entry - worker->entries);
	    }
	  else
	    tw_timer_update_4t_3w_256sl (wheel, entry->timer,
					 timer_ticks (worker, entry->deadline));
	}
      expired = wheel->expired_timer_handles;
    }
  else
    expired = tw_timer_expire_timers_4t_3w_256sl (wheel, now);

  /* Expiration already freed the timer handles. Drain the entire batch
     synchronously before a new query can reuse any released pool slot. */
  u32 *index;
  vec_foreach (index, expired)
    {
      bootstrap_entry_t *entry = pool_elt_at_index (worker->entries, *index);
      if (entry->deadline <= now)
	expire_entry (worker, entry);
      else
	start_timer (worker, entry);
    }
  vec_reset_length (expired);
}

/* This compact geometry has no occupancy bitmap. Only the remaining fast
   slots can expire before the next slow-ring cascade (at most 256 slots). */
static f64
next_wakeup (tw_timer_wheel_4t_3w_256sl_t *wheel, f64 now)
{
  u32 first = wheel->current_index[TW_TIMER_RING_FAST];
  u32 slot = first;
  while (slot < ARRAY_LEN (wheel->w[TW_TIMER_RING_FAST]))
    {
      u32 head = wheel->w[TW_TIMER_RING_FAST][slot].head_index;
      if (wheel->timers[head].next != head)
	break;
      slot++;
    }
  f64 due = wheel->last_run_time + (slot - first + 1) * BOOTSTRAP_TICK;
  /* VLIB rounds to the nearest tick, while the wheel truncates elapsed
     ticks. Wake one VLIB tick beyond the boundary to avoid a second wake. */
  f64 delay = clib_max (due, wheel->next_run_time) - now;
  return clib_max (delay, 0.0) + 1.0 / VLIB_TW_TICKS_PER_SECOND;
}

void
bootstrap_complete (vlib_main_t *vm, bootstrap_worker_t *worker, bootstrap_entry_t *entry,
		    ip4_address_t address, u32 ttl)
{
  finish_request (worker, entry);
  if (!ttl || ttl > 0x7fffffff)
    {
      tw_timer_stop_4t_3w_256sl (worker->wheel, entry->timer);
      worker->failed++;
      release_entry (worker, entry);
    }
  else
    {
      entry->address = address;
      entry->state = MIHOMO_DNS_READY;
      entry->deadline = vlib_time_now (vm) + ttl;
      tw_timer_update_4t_3w_256sl (worker->wheel, entry->timer,
				   timer_ticks (worker, entry->deadline));
      worker->resolved++;
    }
  /* Coalesce timer changes across a whole input frame. */
  vlib_node_set_interrupt_pending (vm, mihomo_dns_sched_node.index);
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
  advance_timers (worker, now);
  uword *index = hash_get_mem (worker->by_name, name);
  bootstrap_entry_t *entry = index ? pool_elt_at_index (worker->entries, *index) : 0;
  if (entry && entry->deadline <= now)
    {
      bootstrap_timeout (worker, entry);
      entry = 0;
    }
  if (entry)
    {
      if (!lookup_only)
	{
	  if (entry->state == MIHOMO_DNS_PENDING)
	    worker->joined++;
	  else
	    worker->hits++;
	}
    }
  else
    {
      if (lookup_only)
	return 0;
      if (pool_elts (worker->entries) == worker->capacity)
	{
	  worker->full++;
	  return VNET_API_ERROR_LIMIT_EXCEEDED;
	}
      pool_get_zero (worker->entries, entry);
      clib_memcpy (entry->name, name, sizeof (entry->name));
      int rv = bootstrap_send (vm, worker, entry);
      if (rv)
	{
	  pool_put (worker->entries, entry);
	  worker->send_errors++;
	  return rv;
	}
      entry->state = MIHOMO_DNS_PENDING;
      hash_set_mem (worker->by_name, entry->name, entry - worker->entries);
      hash_set (worker->by_id, entry->id, entry - worker->entries);
      entry->deadline = now + bootstrap.timeout_ms * 1e-3;
      start_timer (worker, entry);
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
  int rv = bootstrap_lookup (vm, wire, lookup_only, result);
  if (!rv && !lookup_only && result->state == MIHOMO_DNS_PENDING)
    vlib_node_set_interrupt_pending (vm, mihomo_dns_sched_node.index);
  return rv;
}

VLIB_NODE_FN (mihomo_dns_sched_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  bootstrap_worker_t *worker = &bootstrap.workers[vm->thread_index];
  if (!worker->capacity)
    return 0;
  bootstrap_run_commands (vm, worker);
  f64 now = vlib_time_now (vm);
  advance_timers (worker, now);
  if (pool_elts (worker->entries))
    vlib_node_schedule (vm, node->node_index, next_wakeup (worker->wheel, now));
  return 0;
}

VLIB_REGISTER_NODE (mihomo_dns_sched_node) = {
  .name = "mihomo-dns-sched",
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};
