/* SPDX-License-Identifier: Apache-2.0 */

#include <vlibapi/api.h>
#include <vlib/api/api.h>
#include <vnet/ip/ip_types_api.h>
#include <mihomo_dns/mihomo_dns.api_enum.h>
#include <mihomo_dns/mihomo_dns.api_types.h>
#include <mihomo_dns/policy.h>
#define REPLY_MSG_ID_BASE mihomo_dns_main.msg_id_base
#include <vlibapi/api_helper_macros.h>

static void
vl_api_mihomo_dns_config_t_handler (vl_api_mihomo_dns_config_t *mp)
{
  vl_api_mihomo_dns_config_reply_t *rmp;
  dns_resolver_t groups[DNS_MAX_RESOLVERS] = {};
  if (mp->enable)
    {
      vec_validate (groups[0].endpoints, 0);
      groups[0].timeout_ms = mp->timeout_ms;
      ip4_address_decode (mp->server, &groups[0].endpoints[0].server);
    }
  int rv = dns_configure (groups, mp->enable ? mp->capacity : 0);
  vec_free (groups[0].endpoints);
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

static bool
decode_endpoint (dns_endpoint_t *ep, const vl_api_ip4_address_t server,
		 vl_api_mihomo_dns_transport_t transport, u16 port, const u8 *hostname,
		 const u8 *path)
{
  if (!valid_string (hostname, sizeof (ep->hostname)) || !valid_string (path, sizeof (ep->path)))
    return false;
  ip4_address_decode (server, &ep->server);
  ep->transport = (dns_transport_t) transport;
  ep->port = port;
  clib_memcpy (ep->hostname, hostname, sizeof (ep->hostname));
  clib_memcpy (ep->path, path, sizeof (ep->path));
  return true;
}

static bool
add_endpoint (dns_resolver_t *resolver, const vl_api_mihomo_dns_endpoint_t *src, u32 timeout)
{
  if (vec_len (resolver->endpoints) == DNS_MAX_UPSTREAMS ||
      (resolver->endpoints && resolver->timeout_ms != timeout) ||
      !valid_string (src->group, sizeof (src->group)) || (src->table_id && src->group[0]))
    return false;
  dns_endpoint_t *ep;
  vec_add2 (resolver->endpoints, ep, 1);
  resolver->timeout_ms = timeout;
  ep->table_id = src->table_id;
  clib_memcpy (ep->group, src->group, sizeof (ep->group));
  return decode_endpoint (ep, src->server, src->transport, src->port, src->hostname, src->path);
}

static void
encode_endpoint (const dns_endpoint_t *ep, vl_api_mihomo_dns_endpoint_t *dst)
{
  dst->transport = (vl_api_mihomo_dns_transport_t) ep->transport;
  dst->port = ep->port;
  dst->table_id = ep->table_id;
  clib_memcpy (dst->group, ep->group, sizeof (ep->group));
  ip4_address_encode (&ep->server, dst->server);
  clib_memcpy (dst->hostname, ep->hostname, sizeof (ep->hostname));
  clib_memcpy (dst->path, ep->path, sizeof (ep->path));
}

static int
configure_upstreams (const vl_api_mihomo_dns_endpoint_t *list, u32 count, u32 capacity, u32 timeout)
{
  if (!count || count > DNS_MAX_UPSTREAMS)
    return VNET_API_ERROR_INVALID_VALUE;
  dns_resolver_t groups[DNS_MAX_RESOLVERS] = {};
  int rv = VNET_API_ERROR_INVALID_VALUE;
  for (u32 i = 0; i < count; i++)
    if (!add_endpoint (&groups[0], &list[i], timeout))
      goto done;
  rv = dns_configure (groups, capacity);
done:
  vec_free (groups[0].endpoints);
  return rv;
}

static int
replace_groups (vl_api_mihomo_dns_resolver_endpoint_t *items, u32 count, u32 capacity,
		vl_api_mihomo_dns_policy_replace_t *policy)
{
  dns_resolver_t groups[DNS_MAX_RESOLVERS] = {};
  int rv = VNET_API_ERROR_INVALID_VALUE;
  if (count > DNS_MAX_PEERS)
    goto done;
  for (u32 i = 0; i < count; i++)
    {
      const vl_api_mihomo_dns_resolver_endpoint_t *item = items + i;
      if (item->resolver_id >= DNS_MAX_RESOLVERS ||
	  !add_endpoint (&groups[item->resolver_id], &item->endpoint, item->timeout_ms))
	goto done;
    }
  rv = policy ? dns_policy_replace (policy, groups) : dns_configure (groups, count ? capacity : 0);
done:
  if (policy && rv)
    dns_geo_abort (policy->client_index);
  for (u32 i = 0; i < DNS_MAX_RESOLVERS; i++)
    vec_free (groups[i].endpoints);
  return rv;
}

static void
vl_api_mihomo_dns_resolvers_t_handler (vl_api_mihomo_dns_resolvers_t *mp)
{
  vl_api_mihomo_dns_resolvers_reply_t *rmp;
  int rv = replace_groups (mp->endpoints, mp->count, mp->capacity, 0);
  REPLY_MACRO_END (VL_API_MIHOMO_DNS_RESOLVERS_REPLY);
}

static void
vl_api_mihomo_dns_policy_replace_t_handler (vl_api_mihomo_dns_policy_replace_t *mp)
{
  vl_api_mihomo_dns_policy_replace_reply_t *rmp;
  int rv = replace_groups (mp->endpoints, mp->endpoint_count, mp->capacity, mp);
  REPLY_MACRO_END (VL_API_MIHOMO_DNS_POLICY_REPLACE_REPLY);
}

static void
vl_api_mihomo_dns_rules_append_t_handler (vl_api_mihomo_dns_rules_append_t *mp)
{
  vl_api_mihomo_dns_rules_append_reply_t *rmp;
  int rv = dns_rules_append (mp);
  REPLY_MACRO_END (VL_API_MIHOMO_DNS_RULES_APPEND_REPLY);
}

static void
vl_api_mihomo_dns_rules_get_t_handler (vl_api_mihomo_dns_rules_get_t *mp)
{
  vl_api_mihomo_dns_rules_get_reply_t *rmp;
  u32 total = vec_len (dns_policy.rules);
  int rv = !hash_get (dns_geo_readers, mp->client_index) || mp->offset > total ?
	     VNET_API_ERROR_INVALID_VALUE :
	     0;
  u32 count = rv ? 0 : clib_min (total - mp->offset, DNS_POLICY_PAGE);
  u32 bytes = count * sizeof (rmp->rules[0]);
  REPLY_MACRO3_END (VL_API_MIHOMO_DNS_RULES_GET_REPLY, bytes, ({
		      rmp->count = count;
		      if (bytes)
			clib_memcpy_fast (rmp->rules, dns_policy.rules + mp->offset, bytes);
		    }));
}

static void
vl_api_mihomo_dns_geo_append_t_handler (vl_api_mihomo_dns_geo_append_t *mp)
{
  vl_api_mihomo_dns_geo_append_reply_t *rmp;
  int rv = dns_geo_append (mp);
  REPLY_MACRO_END (VL_API_MIHOMO_DNS_GEO_APPEND_REPLY);
}

static void
vl_api_mihomo_dns_geo_get_t_handler (vl_api_mihomo_dns_geo_get_t *mp)
{
  vl_api_mihomo_dns_geo_get_reply_t *rmp;
  u32 total = vec_len (dns_policy.geo);
  int rv = !hash_get (dns_geo_readers, mp->client_index) || mp->offset > total ?
	     VNET_API_ERROR_INVALID_VALUE :
	     0;
  u32 count = rv ? 0 : clib_min (total - mp->offset, DNS_GEO_BATCH);
  u32 bytes = count * sizeof (rmp->prefixes[0]);
  REPLY_MACRO3_END (VL_API_MIHOMO_DNS_GEO_GET_REPLY, bytes, ({
		      rmp->count = count;
		      if (bytes)
			clib_memcpy_fast (rmp->prefixes, dns_policy.geo + mp->offset, bytes);
		    }));
}

static void
encode_policy (vl_api_mihomo_dns_policy_get_reply_t *rmp)
{
  rmp->capacity = mihomo_dns_main.capacity;
  rmp->normal_id = dns_policy.normal_id;
  rmp->direct_id = dns_policy.direct_id;
  rmp->direct_follow = dns_policy.direct_follow;
  rmp->fallback_id = dns_policy.fallback_id;
  rmp->geo_count = vec_len (dns_policy.geo);
  rmp->endpoint_count = 0;
  clib_memset (rmp->endpoints, 0, sizeof (rmp->endpoints));
  for (u32 id = 0; id < DNS_MAX_RESOLVERS; id++)
    {
      dns_resolver_t *group = &mihomo_dns_main.resolvers[id];
      dns_endpoint_t *ep;
      vec_foreach (ep, group->endpoints)
	{
	  vl_api_mihomo_dns_resolver_endpoint_t *item = rmp->endpoints + rmp->endpoint_count++;
	  item->resolver_id = id;
	  item->timeout_ms = group->timeout_ms;
	  encode_endpoint (ep, &item->endpoint);
	}
    }
  u32 count = vec_len (dns_policy.rules);
  rmp->staged_count = count > DNS_POLICY_PAGE ? count : 0;
  rmp->count = rmp->staged_count ? 0 : count;
  if (rmp->count)
    clib_memcpy_fast (rmp->rules, dns_policy.rules, vec_bytes (dns_policy.rules));
}

static void
vl_api_mihomo_dns_policy_get_t_handler (vl_api_mihomo_dns_policy_get_t *mp)
{
  vl_api_mihomo_dns_policy_get_reply_t *rmp;
  bool paged = vec_len (dns_policy.rules) > DNS_POLICY_PAGE;
  if (paged || vec_len (dns_policy.geo))
    hash_set (dns_geo_readers, mp->client_index, 1);
  int rv = 0;
  REPLY_MACRO3_END (VL_API_MIHOMO_DNS_POLICY_GET_REPLY, paged ? 0 : vec_bytes (dns_policy.rules),
		    ({ encode_policy (rmp); }));
}

static void
vl_api_mihomo_dns_resolver_dump_t_handler (vl_api_mihomo_dns_resolver_dump_t *mp)
{
  vl_api_mihomo_dns_resolver_details_t *rmp;
  u32 context = mp->context;
  vl_api_registration_t *rp = vl_api_client_index_to_registration (mp->client_index);
  if (!rp)
    return;
  for (u32 id = 0; id < DNS_MAX_RESOLVERS; id++)
    {
      dns_resolver_t *group = &mihomo_dns_main.resolvers[id];
      dns_endpoint_t *ep;
      vec_foreach (ep, group->endpoints)
	REPLY_MACRO_DETAILS4_END (VL_API_MIHOMO_DNS_RESOLVER_DETAILS, rp, context, ({
				    rmp->capacity = mihomo_dns_main.capacity;
				    rmp->item.resolver_id = id;
				    rmp->item.timeout_ms = group->timeout_ms;
				    encode_endpoint (ep, &rmp->item.endpoint);
				  }));
    }
}

static void
vl_api_mihomo_dns_upstream_t_handler (vl_api_mihomo_dns_upstream_t *mp)
{
  vl_api_mihomo_dns_upstream_reply_t *rmp;
  dns_resolver_t groups[DNS_MAX_RESOLVERS] = {};
  groups[0].timeout_ms = mp->timeout_ms;
  vec_validate (groups[0].endpoints, 0);
  int rv = VNET_API_ERROR_INVALID_VALUE;
  if (decode_endpoint (groups[0].endpoints, mp->server, mp->transport, mp->port, mp->hostname,
		       mp->path))
    rv = dns_configure (groups, mp->capacity);
  vec_free (groups[0].endpoints);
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
vl_api_mihomo_dns_intercept_t_handler (vl_api_mihomo_dns_intercept_t *mp)
{
  vl_api_mihomo_dns_intercept_reply_t *rmp;
  int rv =
    dns_intercept_set (mp->sw_if_index, mp->enable, mp->table_id, mp->resolver_id, mp->fakeip);
  REPLY_MACRO_END (VL_API_MIHOMO_DNS_INTERCEPT_REPLY);
}

static void
vl_api_mihomo_dns_intercept_dump_t_handler (vl_api_mihomo_dns_intercept_dump_t *mp)
{
  vl_api_mihomo_dns_intercept_details_t *rmp;
  u32 context = mp->context;
  vl_api_registration_t *rp = vl_api_client_index_to_registration (mp->client_index);
  if (!rp)
    return;
  dns_intercept_t *cfg;
  vec_foreach (cfg, mihomo_dns_main.interfaces)
    if (cfg->enabled)
      REPLY_MACRO_DETAILS4_END (VL_API_MIHOMO_DNS_INTERCEPT_DETAILS, rp, context, ({
				  rmp->sw_if_index = cfg - mihomo_dns_main.interfaces;
				  rmp->table_id = cfg->table_id;
				  rmp->resolver_id = cfg->resolver_id;
				  rmp->fakeip = cfg->fakeip;
				}));
}

#include <mihomo_dns/mihomo_dns.api.c>

static clib_error_t *
mihomo_dns_api_init (vlib_main_t *vm)
{
  mihomo_dns_main.msg_id_base = setup_message_id_table ();
  const u16 messages[] = { VL_API_MIHOMO_DNS_RESOLVER_DUMP, VL_API_MIHOMO_DNS_INTERCEPT_DUMP,
			   VL_API_MIHOMO_DNS_POLICY_GET,    VL_API_MIHOMO_DNS_POLICY_REPLACE,
			   VL_API_MIHOMO_DNS_GEO_GET,	    VL_API_MIHOMO_DNS_GEO_APPEND,
			   VL_API_MIHOMO_DNS_RULES_APPEND,  VL_API_MIHOMO_DNS_RULES_GET };
  for (u32 i = 0; i < ARRAY_LEN (messages); i++)
    vl_api_set_msg_thread_safe (vlibapi_get_main (), mihomo_dns_main.msg_id_base + messages[i], 1);
  return 0;
}

VLIB_API_INIT_FUNCTION (mihomo_dns_api_init);
