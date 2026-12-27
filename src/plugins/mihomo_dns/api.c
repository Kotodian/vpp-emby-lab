/* SPDX-License-Identifier: Apache-2.0 */

#include <vlibapi/api.h>
#include <vlib/api/api.h>
#include <vnet/ip/ip_types_api.h>
#include <mihomo_dns/mihomo_dns.api_enum.h>
#include <mihomo_dns/mihomo_dns.api_types.h>
#include <mihomo_dns/resolver.h>
#include <vppinfra/crc32.h>

STATIC_ASSERT (MIHOMO_DNS_STATE_MISSING == (int) MIHOMO_DNS_MISSING &&
		 MIHOMO_DNS_STATE_PENDING == (int) MIHOMO_DNS_PENDING &&
		 MIHOMO_DNS_STATE_READY == (int) MIHOMO_DNS_READY,
	       "DNS API state mismatch");

static u16 msg_id_base;
#define REPLY_MSG_ID_BASE msg_id_base
#include <vlibapi/api_helper_macros.h>

typedef struct
{
  u32 client_index, context;
  u8 name[255];
  bool lookup_only;
  int rv;
  mihomo_dns_result_t result;
} bootstrap_command_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  bootstrap_command_t *commands;
  u32 completed;
} command_queue_t;

static command_queue_t *queues;
static u64 queue_drops;
static vlib_node_registration_t mihomo_dns_command_node;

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
  command_queue_t *queue = &queues[*(u32 *) arg];
  if (!queue->completed)
    return;
  for (u32 i = 0; i < queue->completed; i++)
    reply (&queue->commands[i]);
  vec_delete (queue->commands, queue->completed, 0);
  queue->completed = 0;
}

VLIB_NODE_FN (mihomo_dns_command_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  command_queue_t *queue = &queues[vm->thread_index];
  u32 thread = vm->thread_index;
  bool notify = queue->completed == 0;
  while (queue->completed < vec_len (queue->commands))
    {
      bootstrap_command_t *cmd = &queue->commands[queue->completed++];
      cmd->rv = bootstrap_lookup (vm, cmd->name, cmd->lookup_only, &cmd->result);
    }
  if (notify && queue->completed)
    vlib_rpc_call_main_thread (send_completed, (u8 *) &thread, sizeof (thread));
  return 0;
}

VLIB_REGISTER_NODE (mihomo_dns_command_node, static) = {
  .name = "mihomo-dns-command",
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};

void
bootstrap_cancel_commands (u32 thread)
{
  if (!queues)
    return;
  command_queue_t *queue = &queues[thread];
  bootstrap_command_t *cmd;
  vec_foreach (cmd, queue->commands)
    {
      cmd->rv = VNET_API_ERROR_EAGAIN;
      reply (cmd);
    }
  vec_free (queue->commands);
  queue->completed = 0;
}

static void
vl_api_mihomo_dns_config_t_handler (vl_api_mihomo_dns_config_t *mp)
{
  vl_api_mihomo_dns_config_reply_t *rmp;
  bootstrap_endpoint_t *eps = 0;
  if (mp->enable)
    {
      vec_validate (eps, 0);
      ip4_address_decode (mp->server, &eps[0].server);
    }
  int rv = bootstrap_configure (eps, mp->capacity, mp->timeout_ms);
  vec_free (eps);
  REPLY_MACRO_END (VL_API_MIHOMO_DNS_CONFIG_REPLY);
}

static bool
valid_string (const u8 *s, u32 size)
{
  u32 len = strnlen ((const char *) s, size);
  if (len == size)
    return false;
  for (u32 i = len + 1; i < size; i++)
    if (s[i])
      return false;
  return true;
}

static int
configure_upstreams (const vl_api_mihomo_dns_endpoint_t *list, u32 count, u32 capacity, u32 timeout)
{
  if (!count || count > BOOT_MAX_UPSTREAMS)
    return VNET_API_ERROR_INVALID_VALUE;
  bootstrap_endpoint_t *eps = 0;
  vec_validate (eps, count - 1);
  int rv = VNET_API_ERROR_INVALID_VALUE;
  for (u32 i = 0; i < count; i++)
    {
      const vl_api_mihomo_dns_endpoint_t *src = &list[i];
      if (!valid_string (src->hostname, sizeof (src->hostname)) ||
	  !valid_string (src->path, sizeof (src->path)))
	goto done;
      ip4_address_decode (src->server, &eps[i].server);
      eps[i].transport = (bootstrap_transport_t) src->transport;
      eps[i].port = src->port;
      clib_memcpy (eps[i].hostname, src->hostname, sizeof (eps[i].hostname));
      clib_memcpy (eps[i].path, src->path, sizeof (eps[i].path));
    }
  rv = bootstrap_configure (eps, capacity, timeout);
done:
  vec_free (eps);
  return rv;
}

static void
vl_api_mihomo_dns_upstream_t_handler (vl_api_mihomo_dns_upstream_t *mp)
{
  vl_api_mihomo_dns_upstream_reply_t *rmp;
  vl_api_mihomo_dns_endpoint_t ep = { .transport = mp->transport, .port = mp->port };
  clib_memcpy (ep.server, mp->server, sizeof (ep.server));
  clib_memcpy (ep.hostname, mp->hostname, sizeof (ep.hostname));
  clib_memcpy (ep.path, mp->path, sizeof (ep.path));
  int rv = configure_upstreams (&ep, 1, mp->capacity, mp->timeout_ms);
  REPLY_MACRO_END (VL_API_MIHOMO_DNS_UPSTREAM_REPLY);
}

static void
vl_api_mihomo_dns_upstreams_t_handler (vl_api_mihomo_dns_upstreams_t *mp)
{
  vl_api_mihomo_dns_upstreams_reply_t *rmp;
  int rv = configure_upstreams (mp->endpoints, mp->count, mp->capacity, mp->timeout_ms);
  REPLY_MACRO_END (VL_API_MIHOMO_DNS_UPSTREAMS_REPLY);
}

static void
vl_api_mihomo_dns_upstream_get_t_handler (vl_api_mihomo_dns_upstream_get_t *mp)
{
  vl_api_mihomo_dns_upstream_get_reply_t *rmp;
  int rv = mp->index < vec_len (bootstrap.endpoints) ? 0 : VNET_API_ERROR_NO_SUCH_ENTRY;
  REPLY_MACRO2_ZERO_END (
    VL_API_MIHOMO_DNS_UPSTREAM_GET_REPLY, ({
      rmp->count = vec_len (bootstrap.endpoints);
      if (!rv)
	{
	  bootstrap_endpoint_t *ep = &bootstrap.endpoints[mp->index];
	  rmp->endpoint.transport = (vl_api_mihomo_dns_transport_t) ep->transport;
	  rmp->endpoint.port = ep->port;
	  ip4_address_encode (&ep->server, rmp->endpoint.server);
	  clib_memcpy (rmp->endpoint.hostname, ep->hostname, sizeof (ep->hostname));
	  clib_memcpy (rmp->endpoint.path, ep->path, sizeof (ep->path));
	}
    }));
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
  else if (!valid_string (mp->name, sizeof (mp->name)) ||
	   !bootstrap_encode_name ((const char *) mp->name, cmd.name))
    cmd.rv = VNET_API_ERROR_INVALID_VALUE;
  else
    {
      /* Diagnostics consistently visit one shard for each canonical name. */
      u32 hash = clib_crc32c (cmd.name, strlen ((char *) cmd.name));
      u32 thread = bootstrap_owner_thread (hash % bootstrap.owners);
      if (!queues)
	vec_validate_aligned (queues, vlib_num_workers (), CLIB_CACHE_LINE_BYTES);
      command_queue_t *queue = &queues[thread];
      if (vec_len (queue->commands) < VLIB_FRAME_SIZE)
	{
	  vec_add1 (queue->commands, cmd);
	  vlib_node_set_interrupt_pending (vlib_get_main_by_index (thread),
					   mihomo_dns_command_node.index);
	  return;
	}
      queue_drops++;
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
  command_queue_t *queue;
  REPLY_MACRO2_ZERO_END (VL_API_MIHOMO_DNS_STATS_REPLY, ({
			   rmp->enabled = bootstrap.capacity != 0;
			   if (bootstrap.endpoints)
			     ip4_address_encode (&bootstrap.endpoints[0].server, rmp->server);
			   rmp->capacity = bootstrap.capacity;
			   rmp->timeout_ms = bootstrap.timeout_ms;
			   rmp->queue_drops = queue_drops;
			   vec_foreach (queue, queues)
			     rmp->queued += vec_len (queue->commands);
			   vec_foreach (worker, bootstrap.workers)
			     {
			       rmp->in_use += pool_elts (worker->entries);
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
