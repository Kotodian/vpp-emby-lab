/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_dns/resolver.h>
#include <vnet/plugin/plugin.h>
#include <vnet/udp/udp_local.h>
#include <vpp/app/version.h>
#include <vlibapi/api.h>
#include <vlib/api/api.h>
#include <vnet/ip/ip_types_api.h>
#include <mihomo_dns/mihomo_dns.api_enum.h>
#include <sys/random.h>
#include <vlib/handoff.h>
#include <vppinfra/crc32.h>

static u16 msg_id_base;
#define REPLY_MSG_ID_BASE msg_id_base
#include <vlibapi/api_helper_macros.h>

bootstrap_main_t bootstrap;

static void
reply (bootstrap_command_t *mp)
{
  vl_api_mihomo_dns_resolve_reply_t *rmp;
  int rv = mp->rv;
  REPLY_MACRO2_ZERO_END (VL_API_MIHOMO_DNS_RESOLVE_REPLY, ({
			   if (!rv)
			     {
			       rmp->state = mp->result.state;
			       ip4_address_encode (&mp->result.address, rmp->address);
			       rmp->remaining_ms = mp->result.remaining_ms;
			     }
			 }));
}

/* API handlers and VLIB main-thread RPC callbacks run with the worker
   barrier held. The RPC carries only a thread index, never a pool pointer.
   A delayed notification after reset can only collect completed requests. */
static void
send_completed (void *arg)
{
  bootstrap_worker_t *worker = &bootstrap.workers[*(u32 *) arg];
  if (!worker->completed)
    return;
  for (u32 i = 0; i < worker->completed; i++)
    reply (&worker->commands[i]);
  vec_delete (worker->commands, worker->completed, 0);
  worker->completed = 0;
}

void
bootstrap_run_commands (vlib_main_t *vm, bootstrap_worker_t *worker)
{
  u32 thread = vm->thread_index;
  bool notify = worker->completed == 0;
  while (worker->completed < vec_len (worker->commands))
    {
      bootstrap_command_t *cmd = &worker->commands[worker->completed++];
      cmd->rv = bootstrap_lookup (vm, cmd->name, cmd->lookup_only, &cmd->result);
    }
  if (notify && worker->completed)
    vlib_rpc_call_main_thread (send_completed, (u8 *) &thread, sizeof (thread));
}

static void
reset_worker (u32 thread, u32 capacity)
{
  bootstrap_worker_t *worker = &bootstrap.workers[thread];
  bootstrap_command_t *cmd;
  vec_foreach (cmd, worker->commands)
    {
      cmd->rv = VNET_API_ERROR_EAGAIN;
      reply (cmd);
    }
  vec_free (worker->commands);
  worker->completed = 0;
  if (worker->capacity)
    {
      hash_free (worker->by_name);
      hash_free (worker->by_id);
      /* The template's wheel_free clears the pointers after returning
	 individual timers to the pool. Release both allocations directly. */
      pool_free (worker->wheel->timers);
      vec_free (worker->wheel->expired_timer_handles);
      clib_mem_free (worker->wheel);
      worker->wheel = 0;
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
      worker->wheel = clib_mem_alloc (sizeof (*worker->wheel));
      tw_timer_wheel_init_4t_3w_256sl (worker->wheel, 0, BOOTSTRAP_TICK, ~0);
      vec_alloc (worker->commands, VLIB_FRAME_SIZE);
    }
}

static u32
owner_thread (u32 index)
{
  return vlib_num_workers () ? vlib_get_worker_thread_index (index) : 0;
}

static void
remove_port (vlib_main_t *vm, u32 index)
{
  u16 port = bootstrap.workers[owner_thread (index)].port;
  udp_unregister_dst_port (vm, port, 1);
  hash_unset (bootstrap.owner_by_port, port);
}

static int
add_port (vlib_main_t *vm, u32 index)
{
  u32 thread = owner_thread (index);
  bootstrap_worker_t *worker = &bootstrap.workers[thread];
  if (!worker->port || udp_is_valid_dst_port (worker->port, 1))
    {
      u16 seed;
      if (getrandom (&seed, sizeof (seed), 0) != sizeof (seed))
	return VNET_API_ERROR_SYSCALL_ERROR_1;
      u32 i;
      for (i = 0; i < 16384; i++)
	{
	  u16 port = 49152 + ((seed + i) & 16383);
	  if (!udp_is_valid_dst_port (port, 1))
	    {
	      worker->port = port;
	      break;
	    }
	}
      if (i == 16384)
	return VNET_API_ERROR_ADDRESS_IN_USE;
    }
  udp_register_dst_port (vm, worker->port, mihomo_dns_input_node.index, 1);
  hash_set (bootstrap.owner_by_port, worker->port, thread);
  return 0;
}

static int
configure (vlib_main_t *vm, vl_api_mihomo_dns_config_t *mp)
{
  bootstrap_main_t *bm = &bootstrap;
  ip4_address_t server = {};
  u32 capacity = 0, timeout = 0;
  if (mp->enable)
    {
      ip4_address_decode (mp->server, &server);
      capacity = mp->capacity;
      timeout = mp->timeout_ms;
      if (!server.as_u8[0] || server.as_u8[0] >= 224 || !capacity || capacity > 4096 || !timeout ||
	  timeout > 60000)
	return VNET_API_ERROR_INVALID_VALUE;
    }
  if (capacity == bm->capacity && timeout == bm->timeout_ms && server.as_u32 == bm->server.as_u32)
    return 0;

  if (!bm->workers)
    {
      vec_validate_aligned (bm->workers, vlib_num_workers (), CLIB_CACHE_LINE_BYTES);
      bm->owner_by_port = hash_create (0, sizeof (uword));
      if (vlib_num_workers ())
	bm->handoff_index = vlib_handoff_alloc_queues (&(vlib_handoff_alloc_queues_args_t){
	  .node_index = mihomo_dns_input_node.index,
	  .queue_size = VLIB_FRAME_SIZE,
	});
    }

  u32 owners = clib_min (capacity, clib_max (1u, vlib_num_workers ()));
  /* Reserve new listeners before disposing of the live configuration. */
  for (u32 i = bm->owners; i < owners; i++)
    {
      int rv = add_port (vm, i);
      if (rv)
	{
	  while (i > bm->owners)
	    remove_port (vm, --i);
	  return rv;
	}
    }
  for (u32 i = owners; i < bm->owners; i++)
    remove_port (vm, i);
  for (u32 i = 0; i < clib_max (bm->owners, owners); i++)
    {
      u32 share = i < owners ? capacity / owners + (i < capacity % owners) : 0;
      reset_worker (owner_thread (i), share);
    }
  bm->owners = owners;
  bm->capacity = capacity;
  bm->server = server;
  bm->timeout_ms = timeout;
  return 0;
}

static void
vl_api_mihomo_dns_config_t_handler (vl_api_mihomo_dns_config_t *mp)
{
  vl_api_mihomo_dns_config_reply_t *rmp;
  int rv = configure (vlib_get_main (), mp);
  REPLY_MACRO_END (VL_API_MIHOMO_DNS_CONFIG_REPLY);
}

static void
vl_api_mihomo_dns_resolve_t_handler (vl_api_mihomo_dns_resolve_t *mp)
{
  bootstrap_command_t cmd = {
    .client_index = mp->client_index,
    .context = mp->context,
    .lookup_only = mp->lookup_only,
  };
  if (!bootstrap.owners)
    cmd.rv = VNET_API_ERROR_FEATURE_DISABLED;
  else if (!bootstrap_encode_name ((const char *) mp->name, cmd.name))
    cmd.rv = VNET_API_ERROR_INVALID_VALUE;
  else
    {
      u32 len = strlen ((const char *) mp->name);
      for (u32 i = len + 1; i < sizeof (mp->name); i++)
	if (mp->name[i])
	  {
	    cmd.rv = VNET_API_ERROR_INVALID_VALUE;
	    reply (&cmd);
	    return;
	  }
      /* Diagnostics consistently visit one shard for each canonical name. */
      u32 hash = clib_crc32c (cmd.name, strlen ((char *) cmd.name));
      u32 thread = owner_thread (hash % bootstrap.owners);
      bootstrap_worker_t *worker = &bootstrap.workers[thread];
      if (vec_len (worker->commands) < VLIB_FRAME_SIZE)
	{
	  vec_add1 (worker->commands, cmd);
	  vlib_node_set_interrupt_pending (vlib_get_main_by_index (thread),
					   mihomo_dns_sched_node.index);
	  return;
	}
      bootstrap.queue_drops++;
      cmd.rv = VNET_API_ERROR_BUSY;
    }
  reply (&cmd);
}

static void
vl_api_mihomo_dns_stats_t_handler (vl_api_mihomo_dns_stats_t *mp)
{
  vl_api_mihomo_dns_stats_reply_t *rmp;
  int rv = 0;
  bootstrap_worker_t *worker;
  REPLY_MACRO2_ZERO_END (VL_API_MIHOMO_DNS_STATS_REPLY, ({
			   rmp->enabled = bootstrap.capacity != 0;
			   ip4_address_encode (&bootstrap.server, rmp->server);
			   rmp->capacity = bootstrap.capacity;
			   rmp->timeout_ms = bootstrap.timeout_ms;
			   rmp->queue_drops = bootstrap.queue_drops;
			   vec_foreach (worker, bootstrap.workers)
			     {
			       rmp->in_use += pool_elts (worker->entries);
			       rmp->queued += vec_len (worker->commands);
			       rmp->pending += worker->pending;
			       rmp->peak += worker->peak;
			       rmp->queries += worker->queries;
			       rmp->joined += worker->joined;
			       rmp->hits += worker->hits;
			       rmp->resolved += worker->resolved;
			       rmp->expired += worker->expired;
			       rmp->timeouts += worker->timeouts;
			       rmp->late += worker->late;
			       rmp->invalid += worker->invalid;
			       rmp->failed += worker->failed;
			       rmp->full += worker->full;
			       rmp->send_errors += worker->send_errors;
			       rmp->handoff_drops += worker->handoff_drops;
			     }
			 }));
}

#include <mihomo_dns/mihomo_dns.api.c>

static clib_error_t *
mihomo_dns_init (vlib_main_t *vm)
{
  msg_id_base = setup_message_id_table ();
  return 0;
}

VLIB_API_INIT_FUNCTION (mihomo_dns_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Mihomo IPv4 bootstrap DNS",
};
