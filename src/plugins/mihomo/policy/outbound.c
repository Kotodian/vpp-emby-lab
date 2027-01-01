/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo/mihomo.h>
#include <mihomo/policy/domain.h>
#include <mihomo_dns/route.h>
#include <mihomo/dpo/forward.h>
#include <vnet/fib/ip4_fib.h>
#include <arpa/inet.h>
#include <vnet/dpo/drop_dpo.h>
#include <vnet/dpo/lookup_dpo.h>

int
mihomo_outbound_add_del (bool is_add, const u8 *name, u8 action)
{
  mihomo_main_t *mm = &mihomo_main;
  uword *id = hash_get_mem (mm->outbound_by_name, name);
  index_t index = id ? *id : INDEX_INVALID;
  mihomo_outbound_t *ob = index != INDEX_INVALID ? mihomo_outbound_get (index) : 0;

  if (ob && (ob->action == MIHOMO_ACTION_SESSION) != (action == MIHOMO_ACTION_SESSION))
    return VNET_API_ERROR_INVALID_VALUE;

  if (ob && is_add && ob->action == action)
    return 0;
  if (ob && (ob->memberships || vlib_get_simple_counter (&mm->flow_refs, index)))
    return VNET_API_ERROR_RSRC_IN_USE;

  if (!is_add)
    {
      if (!ob)
	return 0;
      hash_unset_mem (mm->outbound_by_name, ob->name);
      dpo_reset (&ob->dpo);
      vec_free (ob->name);
      pool_put (mm->outbounds, ob);
      return 0;
    }

  /* Stack once from the group node so a pinned outbound stays usable after deselection. */
  dpo_id_t parent = DPO_INVALID;
  if (action == MIHOMO_ACTION_DIRECT)
    lookup_dpo_add_or_lock_w_fib_index (fib_table_find (FIB_PROTOCOL_IP4, 0), DPO_PROTO_IP4,
					LOOKUP_UNICAST, LOOKUP_INPUT_DST_ADDR,
					LOOKUP_TABLE_FROM_CONFIG, &parent);
  else if (action == MIHOMO_ACTION_REJECT)
    dpo_copy (&parent, drop_dpo_get (DPO_PROTO_IP4));
  else if (action == MIHOMO_ACTION_SESSION)
    {
      int rv = mihomo_session_get_dpo_by_name (&parent, name);
      if (rv)
	return rv;
    }
  else
    return VNET_API_ERROR_UNSUPPORTED;

  if (index == INDEX_INVALID)
    {
      if (!mm->outbound_by_name)
	mm->outbound_by_name = hash_create_string (0, sizeof (uword));
      pool_get_aligned_zero (mm->outbounds, ob, CLIB_CACHE_LINE_BYTES);
      index = ob - mm->outbounds;
      vlib_validate_simple_counter (&mm->flow_refs, index);
      ASSERT (vlib_get_simple_counter (&mm->flow_refs, index) == 0);
      ob->name = format (0, "%s%c", name, 0);
      hash_set_mem (mm->outbound_by_name, ob->name, index);
    }
  else
    ob = mihomo_outbound_get (index);

  ob->action = action;
  dpo_stack (mm->group_type, DPO_PROTO_IP4, &ob->dpo, &parent);
  dpo_reset (&parent);
  return 0;
}

static index_t
dns_policy_group (const dns_route_t *route, ip4_address_t address, u16 port, const char *hostname)
{
  domain_policy_t *policy = domain_policy_get (route->index);
  index_t rule;
  if (policy)
    {
      const char *host = route->use_hostname ? hostname : 0;
      rule = domain_rule (policy, domain_evaluate_tcp (policy, address, port, host));
    }
  else
    {
      u32 lb = ip4_fib_forwarding_lookup (route->index, &address);
      const dpo_id_t *dpo = load_balance_get_bucket (lb, 0);
      rule = dpo->dpoi_type == mihomo_main.rule_type ? dpo->dpoi_index : INDEX_INVALID;
    }
  return rule == INDEX_INVALID ? INDEX_INVALID : mihomo_rule_next (rule)->dpoi_index;
}

/* Validation must neither advance a load-balancer cursor nor acquire references. */
static int
dns_route_resolve (u32 table_id, const u8 *name, ip4_address_t address, u16 port,
		   const char *hostname, dns_route_t *route)
{
  if (table_id)
    {
      route->type = DNS_ROUTE_POLICY;
      route->index = fib_table_find (FIB_PROTOCOL_IP4, table_id);
      if (route->index == INDEX_INVALID)
	return VNET_API_ERROR_NO_SUCH_FIB;
      ip4_address_t literal;
      route->use_hostname = hostname[0] && inet_pton (AF_INET, hostname, &literal) != 1;
      return dns_policy_group (route, address, port, hostname) == INDEX_INVALID ?
	       VNET_API_ERROR_NO_SUCH_ENTRY :
	       0;
    }
  route->index = mihomo_group_by_name (name);
  if (route->index != INDEX_INVALID)
    {
      route->type = DNS_ROUTE_GROUP;
      return mihomo_group_get (route->index)->selected == INDEX_INVALID ?
	       VNET_API_ERROR_NO_SUCH_ENTRY :
	       0;
    }
  uword *leaf = hash_get_mem (mihomo_main.outbound_by_name, name);
  if (!leaf)
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  route->type = DNS_ROUTE_OUTBOUND;
  route->index = *leaf;
  mihomo_stream_route_t stream;
  return mihomo_stream_route (route->index, &stream);
}

static void
dns_route_ref (const dns_route_t *route, bool acquire)
{
  index_t index = route->index;
  switch (route->type)
    {
    case DNS_ROUTE_POLICY:
      if (acquire)
	fib_table_lock (index, FIB_PROTOCOL_IP4, mihomo_main.source);
      else
	fib_table_unlock (index, FIB_PROTOCOL_IP4, mihomo_main.source);
      break;
    case DNS_ROUTE_GROUP:
      if (acquire)
	mihomo_group_get (index)->locks++;
      else
	mihomo_dialer_group_unlock (index);
      break;
    case DNS_ROUTE_OUTBOUND:
      mihomo_stream_ref (index, acquire);
      break;
    case DNS_ROUTE_DIRECT:
      break;
    }
}

static int
dns_route_select (const dns_route_t *route, ip4_address_t address, u16 port, const char *hostname,
		  mihomo_stream_route_t *stream)
{
  index_t index = route->index;
  if (route->type == DNS_ROUTE_POLICY)
    index = dns_policy_group (route, address, port, hostname);
  if (route->type != DNS_ROUTE_OUTBOUND && index != INDEX_INVALID)
    index = mihomo_group_pick (index, address, true, false);
  if (index == INDEX_INVALID)
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  return mihomo_stream_route (index, stream);
}

static void
mihomo_dns_slot_done (u32 thread, u32 slot, ip4_address_t address)
{
  mihomo_fakeip_slot_done (thread, slot, address);
  mihomo_probe_dns_done (thread, slot, address);
}

static void
mihomo_dns_slots_flush (u8 changed)
{
  mihomo_fakeip_slots_flush (changed);
  if (changed & 1)
    mihomo_probe_dns_done (INDEX_INVALID, INDEX_INVALID, (ip4_address_t) {});
}

__clib_export const mihomo_dns_core_t mihomo_dns_core = {
  .resolve = dns_route_resolve,
  .ref = dns_route_ref,
  .select = dns_route_select,
  .slot_done = mihomo_dns_slot_done,
  .slots_flush = mihomo_dns_slots_flush,
  .fakeip_route = mihomo_fakeip_route,
};
