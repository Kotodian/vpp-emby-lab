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

/* Tree keys are stable indices into this thread's fixed pool. */
static int
earlier (u32 a, u32 b)
{
  bootstrap_entry_t *entries = bootstrap.workers[vlib_get_thread_index ()].entries;
  return entries[a].deadline < entries[b].deadline;
}

static bootstrap_entry_t *
first_due (bootstrap_worker_t *worker)
{
  rb_tree_t *tree = &worker->deadlines;
  if (!pool_elts (worker->entries))
    return 0;
  rb_node_t *first = rb_tree_min_subtree (tree, rb_node (tree, rb_tree_root (tree)));
  return pool_elt_at_index (worker->entries, first->key);
}

static void
set_deadline (bootstrap_worker_t *worker, bootstrap_entry_t *entry, f64 deadline)
{
  entry->deadline = deadline;
  entry->timer = rb_tree_add_custom (&worker->deadlines, entry - worker->entries, 0, earlier);
}

static void
unlink_entry (bootstrap_worker_t *worker, bootstrap_entry_t *entry)
{
  rb_tree_del_node (&worker->deadlines, rb_node (&worker->deadlines, entry->timer));
  if (entry->state == MIHOMO_DNS_PENDING)
    {
      hash_unset (worker->by_id, entry->id);
      worker->pending--;
    }
}

static void
release_entry (bootstrap_worker_t *worker, bootstrap_entry_t *entry)
{
  hash_unset_mem (worker->by_name, entry->name);
  pool_put (worker->entries, entry);
}

void
bootstrap_expire (bootstrap_worker_t *worker, f64 now)
{
  bootstrap_entry_t *entry;
  while ((entry = first_due (worker)) && entry->deadline <= now)
    {
      if (entry->state == MIHOMO_DNS_PENDING)
	worker->timeouts++;
      else
	worker->expired++;
      unlink_entry (worker, entry);
      release_entry (worker, entry);
    }
}

void
bootstrap_complete (vlib_main_t *vm, bootstrap_worker_t *worker, bootstrap_entry_t *entry,
		    ip4_address_t address, u32 ttl)
{
  unlink_entry (worker, entry);
  if (!ttl || ttl > 0x7fffffff)
    {
      worker->failed++;
      release_entry (worker, entry);
    }
  else
    {
      entry->address = address;
      entry->state = MIHOMO_DNS_READY;
      set_deadline (worker, entry, vlib_time_now (vm) + ttl);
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
  bootstrap_expire (worker, now);
  uword *index = hash_get_mem (worker->by_name, name);
  bootstrap_entry_t *entry;
  if (index)
    {
      entry = pool_elt_at_index (worker->entries, *index);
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
      set_deadline (worker, entry, now + bootstrap.timeout_ms * 1e-3);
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
  bootstrap_expire (worker, now);
  bootstrap_entry_t *next = first_due (worker);
  if (next)
    vlib_node_schedule (vm, node->node_index, next->deadline - now);
  return 0;
}

VLIB_REGISTER_NODE (mihomo_dns_sched_node) = {
  .name = "mihomo-dns-sched",
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};
