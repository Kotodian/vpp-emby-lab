/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_dns/resolver.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>

bootstrap_main_t bootstrap;

static void
reset_worker (u32 thread, u32 capacity)
{
  bootstrap_worker_t *worker = &bootstrap.workers[thread];
  bootstrap_cancel_commands (thread);
  if (worker->capacity)
    {
      hash_free (worker->by_name);
      hash_free (worker->by_id);
      vec_free (worker->groups);
      pool_free (worker->entries);
      /* Interrupt dispatch cancels the old timer on its owning VM. */
      vlib_node_set_interrupt_pending (vlib_get_main_by_index (thread),
				       mihomo_dns_sched_node.index);
    }
  worker->capacity = capacity;
  worker->pending = worker->peak = 0;
  if (capacity)
    {
      pool_init_fixed (worker->entries, capacity);
      worker->by_name = hash_create_string (capacity, sizeof (uword));
      worker->by_id = hash_create (capacity, sizeof (uword));
      vec_validate (worker->groups, (capacity - 1) / uword_bits);
      worker->wakeup = CLIB_F64_MAX;
    }
}

u32
bootstrap_owner_thread (u32 index)
{
  return vlib_num_workers () ? vlib_get_worker_thread_index (index) : 0;
}

int
bootstrap_configure (bool enable, ip4_address_t server, u32 capacity, u32 timeout)
{
  bootstrap_main_t *bm = &bootstrap;
  if (!enable)
    {
      server.as_u32 = 0;
      capacity = timeout = 0;
    }
  else if (!server.as_u8[0] || server.as_u8[0] >= 224 || !capacity || capacity > 4096 || !timeout ||
	   timeout > 60000)
    return VNET_API_ERROR_INVALID_VALUE;
  if (capacity == bm->capacity && timeout == bm->timeout_ms && server.as_u32 == bm->server.as_u32)
    return 0;

  if (!bm->workers)
    vec_validate_aligned (bm->workers, vlib_num_workers (), CLIB_CACHE_LINE_BYTES);

  u32 owners = clib_min (capacity, clib_max (1u, vlib_num_workers ()));
  int rv = bootstrap_channels_configure (owners);
  if (rv)
    return rv;
  for (u32 i = 0; i < clib_max (bm->owners, owners); i++)
    {
      u32 share = i < owners ? capacity / owners + (i < capacity % owners) : 0;
      reset_worker (bootstrap_owner_thread (i), share);
    }
  bm->owners = owners;
  bm->capacity = capacity;
  bm->server = server;
  bm->timeout_ms = timeout;
  return 0;
}

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Mihomo IPv4 bootstrap DNS",
};
