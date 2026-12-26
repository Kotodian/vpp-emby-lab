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

static u16 msg_id_base;
#define REPLY_MSG_ID_BASE msg_id_base
#include <vlibapi/api_helper_macros.h>

bootstrap_main_t bootstrap;

void
bootstrap_remove (bootstrap_entry_t *entry)
{
  bootstrap.pending -= entry->state == MIHOMO_DNS_PENDING;
  bootstrap.in_use--;
  entry->state = MIHOMO_DNS_MISSING;
}

void
bootstrap_expire (bootstrap_entry_t *entry, f64 now)
{
  if (entry->state == MIHOMO_DNS_MISSING || now < entry->deadline)
    return;
  if (entry->state == MIHOMO_DNS_PENDING)
    bootstrap.timeouts++;
  else
    bootstrap.expired++;
  bootstrap_remove (entry);
}

static void
sweep (f64 now)
{
  bootstrap_entry_t *entry;
  vec_foreach (entry, bootstrap.entries)
    bootstrap_expire (entry, now);
}

static void
release_replies (vlib_main_t *vm)
{
  if (vec_len (bootstrap.replies))
    vlib_buffer_free (vm, bootstrap.replies, vec_len (bootstrap.replies));
  vec_reset_length (bootstrap.replies);
}

static uword
resolver_process (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  while (1)
    {
      if (bootstrap.in_use)
	vlib_process_wait_for_event_or_clock (vm, 0.05);
      else
	vlib_process_wait_for_event (vm);
      vlib_process_get_events (vm, 0);
      u32 *bi;
      vec_foreach (bi, bootstrap.replies)
	bootstrap_receive (vlib_get_buffer (vm, *bi), vlib_time_now (vm));
      release_replies (vm);
      sweep (vlib_time_now (vm));
    }
  return 0;
}

VLIB_REGISTER_NODE (mihomo_dns_process_node) = {
  .function = resolver_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "mihomo-dns-process",
};

static int
register_port (vlib_main_t *vm)
{
  bootstrap_main_t *bm = &bootstrap;
  if (!bm->port || udp_is_valid_dst_port (bm->port, 1))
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
	      bm->port = port;
	      break;
	    }
	}
      if (i == 16384)
	return VNET_API_ERROR_ADDRESS_IN_USE;
    }
  bootstrap_enable_handoff ();
  udp_register_dst_port (vm, bm->port, mihomo_dns_input_node.index, 1);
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
      if (!bm->entries)
	{
	  int rv = register_port (vm);
	  if (rv)
	    return rv;
	}
    }
  else if (bm->entries)
    udp_unregister_dst_port (vm, bm->port, 1);

  if (capacity == vec_len (bm->entries) && timeout == bm->timeout_ms &&
      server.as_u32 == bm->server.as_u32)
    return 0;
  bm->generation++;
  bm->late += vec_len (bm->replies);
  release_replies (vm);
  vec_free (bm->replies);
  vec_free (bm->entries);
  if (capacity)
    {
      vec_validate (bm->entries, capacity - 1);
      vec_alloc (bm->replies, VLIB_FRAME_SIZE);
    }
  bm->server = server;
  bm->timeout_ms = timeout;
  bm->in_use = bm->pending = bm->peak = 0;
  return 0;
}

static void
vl_api_mihomo_dns_config_t_handler (vl_api_mihomo_dns_config_t *mp)
{
  vl_api_mihomo_dns_config_reply_t *rmp;
  int rv = configure (vlib_get_main (), mp);
  REPLY_MACRO_END (VL_API_MIHOMO_DNS_CONFIG_REPLY);
}

static bool
encode_name (const u8 *name, u32 size, u8 *wire)
{
  u32 len = strnlen ((const char *) name, size);
  if (!len || len == size)
    return false;
  for (u32 i = len + 1; i < size; i++)
    if (name[i])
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

static int
resolve (vlib_main_t *vm, vl_api_mihomo_dns_resolve_t *mp, f64 now, bootstrap_entry_t **result)
{
  bootstrap_main_t *bm = &bootstrap;
  bootstrap_entry_t *slot = 0;
  u8 name[255] = {};
  if (!bm->entries)
    return VNET_API_ERROR_FEATURE_DISABLED;
  if (!encode_name (mp->name, sizeof (mp->name), name))
    return VNET_API_ERROR_INVALID_VALUE;

  bootstrap_entry_t *entry;
  vec_foreach (entry, bm->entries)
    {
      bootstrap_expire (entry, now);
      if (entry->state == MIHOMO_DNS_MISSING)
	slot = entry;
      else if (!memcmp (entry->name, name, sizeof (name)))
	{
	  if (!mp->lookup_only)
	    {
	      if (entry->state == MIHOMO_DNS_PENDING)
		bm->joined++;
	      else
		bm->hits++;
	    }
	  *result = entry;
	  return 0;
	}
    }
  if (mp->lookup_only)
    return 0;
  if (!slot)
    {
      bm->full++;
      return VNET_API_ERROR_LIMIT_EXCEEDED;
    }

  clib_memcpy (slot->name, name, sizeof (name));
  int rv = bootstrap_send (vm, slot);
  if (rv)
    {
      bm->send_errors++;
      return rv;
    }
  slot->state = MIHOMO_DNS_PENDING;
  slot->deadline = now + bm->timeout_ms * 1e-3;
  slot->address.as_u32 = 0;
  bm->queries++;
  bm->pending++;
  if (++bm->in_use == 1)
    vlib_process_signal_event (vm, mihomo_dns_process_node.index, 1, 0);
  bm->peak = clib_max (bm->peak, bm->in_use);
  *result = slot;
  return 0;
}

static void
vl_api_mihomo_dns_resolve_t_handler (vl_api_mihomo_dns_resolve_t *mp)
{
  vl_api_mihomo_dns_resolve_reply_t *rmp;
  vlib_main_t *vm = vlib_get_main ();
  f64 now = vlib_time_now (vm);
  bootstrap_entry_t *entry = 0;
  int rv = resolve (vm, mp, now, &entry);
  REPLY_MACRO2_ZERO_END (VL_API_MIHOMO_DNS_RESOLVE_REPLY, ({
			   if (entry)
			     {
			       rmp->state = entry->state;
			       ip4_address_encode (&entry->address, rmp->address);
			       rmp->remaining_ms = (entry->deadline - now) * 1000;
			     }
			 }));
}

static void
vl_api_mihomo_dns_stats_t_handler (vl_api_mihomo_dns_stats_t *mp)
{
  vl_api_mihomo_dns_stats_reply_t *rmp;
  int rv = 0;
  REPLY_MACRO2_END (VL_API_MIHOMO_DNS_STATS_REPLY, ({
		      rmp->enabled = bootstrap.entries != 0;
		      ip4_address_encode (&bootstrap.server, rmp->server);
		      rmp->capacity = vec_len (bootstrap.entries);
		      rmp->timeout_ms = bootstrap.timeout_ms;
		      rmp->in_use = bootstrap.in_use;
		      rmp->pending = bootstrap.pending;
		      rmp->peak = bootstrap.peak;
		      rmp->queries = bootstrap.queries;
		      rmp->joined = bootstrap.joined;
		      rmp->hits = bootstrap.hits;
		      rmp->resolved = bootstrap.resolved;
		      rmp->expired = bootstrap.expired;
		      rmp->timeouts = bootstrap.timeouts;
		      rmp->late = bootstrap.late;
		      rmp->invalid = bootstrap.invalid;
		      rmp->failed = bootstrap.failed;
		      rmp->full = bootstrap.full;
		      rmp->send_errors = bootstrap.send_errors;
		      rmp->queued = vec_len (bootstrap.replies);
		      rmp->handoff_drops = clib_atomic_load_relax_n (&bootstrap.handoff_drops);
		      rmp->queue_drops = bootstrap.queue_drops;
		    }));
}

#include <mihomo_dns/mihomo_dns.api.c>

static clib_error_t *
mihomo_dns_init (vlib_main_t *vm)
{
  bootstrap.handoff_index = ~0;
  msg_id_base = setup_message_id_table ();
  return 0;
}

VLIB_API_INIT_FUNCTION (mihomo_dns_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Mihomo IPv4 bootstrap DNS",
};
