/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_dns/policy.h>
#include <vnet/plugin/plugin.h>
#include <vlib/unix/plugin.h>
#include <vpp/app/version.h>

dns_main_t mihomo_dns_main;

static clib_error_t *
mihomo_dns_init (vlib_main_t *vm)
{
  dns_main_t *dm = &mihomo_dns_main;
  dm->core = vlib_get_plugin_symbol ("mihomo_plugin.so", "mihomo_dns_core");

  bool http = vlib_get_plugin_symbol ("http_plugin.so", "vlib_plugin_registration");
  bool tls = vlib_get_plugin_symbol ("tlspicotls_plugin.so", "vlib_plugin_registration");
  bool quic = vlib_get_plugin_symbol ("quic_plugin.so", "vlib_plugin_registration") &&
	      vlib_get_plugin_symbol ("quic_quicly_plugin.so", "vlib_plugin_registration");
  dm->transport_supported[DNS_UPSTREAM_UDP] = true;
  dm->transport_supported[DNS_UPSTREAM_TCP] = true;
  dm->transport_supported[DNS_UPSTREAM_DOT] = tls;
  dm->transport_supported[DNS_UPSTREAM_DOH] = tls && http;
  dm->transport_supported[DNS_UPSTREAM_DOQ] = quic;
  dm->transport_supported[DNS_UPSTREAM_DOH3] = quic && http;
  return 0;
}

VLIB_INIT_FUNCTION (mihomo_dns_init);

static clib_error_t *
dns_stats_init (vlib_main_t *vm)
{
  dns_counters_t *c = &mihomo_dns_main.counters;
#define _(name)                                                                                    \
  c->name.stat_segment_name = "/mihomo/dns/" #name;                                                \
  vlib_validate_simple_counter (&c->name, 0);
  foreach_dns_counter (_)
#undef _
    return 0;
}

VLIB_MAIN_LOOP_ENTER_FUNCTION (dns_stats_init);

/* Slot capacity is a lookup-only scratch key. Stored keys are always live
   entry indices. Rehashing resolves them relative to the owner. */
static uword
resolver_key_sum (hash_t *h, uword index)
{
  return hash_memory (&mihomo_dns_main.workers[h->user].keys[index], sizeof (dns_key_t), 0);
}

static uword
resolver_key_equal (hash_t *h, uword a, uword b)
{
  dns_key_t *keys = mihomo_dns_main.workers[h->user].keys;
  return !memcmp (&keys[a], &keys[b], sizeof (dns_key_t));
}

static void
reset_worker (u32 thread, u32 capacity, bool datagrams)
{
  dns_worker_t *worker = &mihomo_dns_main.workers[thread];
  if (worker->capacity)
    {
      hash_free (worker->by_name);
      hash_free (worker->by_id);
      vec_free (worker->groups);
      pool_free (worker->entries);
      vec_free (worker->keys);
      /* Interrupt dispatch cancels the old timer on its owning VM. */
      vlib_node_set_interrupt_pending (vlib_get_main_by_index (thread),
				       mihomo_dns_sched_node.index);
    }
  clib_memset (worker->next_upstream, 0, sizeof (worker->next_upstream));
  worker->capacity = capacity;
  worker->peak = 0;
  dns_set (worker, in_use, 0);
  dns_set (worker, peak, 0);
  dns_set (worker, pending, 0);
  if (capacity)
    {
      _pool_init_fixed ((void **) &worker->entries, sizeof (*worker->entries), capacity,
			CLIB_CACHE_LINE_BYTES);
      vec_validate_aligned (worker->keys, capacity, CLIB_CACHE_LINE_BYTES);
      worker->by_name =
	hash_create2 (capacity, thread, 0, resolver_key_sum, resolver_key_equal, 0, 0);
      if (datagrams)
	worker->by_id = hash_create (capacity, sizeof (uword));
      vec_validate (worker->groups, (capacity - 1) / uword_bits);
      worker->wakeup = CLIB_F64_MAX;
    }
}

static bool
validate_endpoint (dns_endpoint_t *ep)
{
  static const u16 ports[] = { 53, 53, 853, 443, 853, 443 };
  if (ep->transport >= ARRAY_LEN (ports) || !ep->server.as_u8[0] || ep->server.as_u8[0] >= 224)
    return false;
  if (!ep->port)
    ep->port = ports[ep->transport];
  if (ep->transport >= DNS_UPSTREAM_DOT)
    {
      u8 wire[255];
      if (!dns_encode_name (ep->hostname, wire))
	return false;
    }
  else if (ep->hostname[0])
    return false;
  if (ep->transport != DNS_UPSTREAM_DOH && ep->transport != DNS_UPSTREAM_DOH3)
    return !ep->path[0];
  if (!ep->path[0])
    clib_memcpy (ep->path, "/dns-query", sizeof ("/dns-query"));
  for (const char *p = ep->path; *p; p++)
    if (*p <= ' ' || *p > '~' || *p == '#')
      return false;
  return ep->path[0] == '/';
}

static int
validate_route (dns_main_t *dm, dns_endpoint_t *ep)
{
  if (!ep->table_id && (!ep->group[0] || !strcmp ((const char *) ep->group, "DIRECT")))
    return 0;
  if (!dm->core || ep->transport < DNS_UPSTREAM_TCP || ep->transport > DNS_UPSTREAM_DOH)
    return VNET_API_ERROR_UNSUPPORTED;
  return dm->core->resolve (ep->table_id, ep->group, ep->server, ep->port, ep->hostname,
			    &ep->route);
}

static void
ref_routes (dns_resolver_t *resolvers, u8 changed, bool acquire)
{
  u32 id;
  foreach_set_bit_index (id, changed)
    {
      dns_endpoint_t *ep;
      vec_foreach (ep, resolvers[id].endpoints)
	if (ep->route.type != DNS_ROUTE_DIRECT)
	  mihomo_dns_main.core->ref (&ep->route, acquire);
    }
}

static bool
validate_resolver (dns_resolver_t *resolver, bool *datagrams)
{
  dns_endpoint_t *eps = resolver->endpoints;
  if (vec_len (eps) > DNS_MAX_UPSTREAMS || !resolver->timeout_ms || resolver->timeout_ms > 60000)
    return false;
  for (u32 i = 0; i < vec_len (eps); i++)
    {
      if (!validate_endpoint (&eps[i]) ||
	  (eps[i].transport >= DNS_UPSTREAM_DOT) != (eps[0].transport >= DNS_UPSTREAM_DOT))
	return false;
      for (u32 j = 0; j < i; j++)
	if (!memcmp (&eps[i], &eps[j], sizeof (*eps)))
	  return false;
      *datagrams |= eps[i].transport == DNS_UPSTREAM_UDP;
    }
  return true;
}

/* Validate the full replacement before changing listeners. The caller
   releases any vectors not transferred to the active configuration. */
int
dns_configure (dns_resolver_t *resolvers, u32 capacity)
{
  dns_policy_t empty = {};
  int rv = dns_configure_policy (resolvers, capacity, &empty);
  dns_policy_free (&empty);
  return rv;
}

int
dns_configure_policy (dns_resolver_t *resolvers, u32 capacity, dns_policy_t *policy)
{
  dns_main_t *dm = &mihomo_dns_main;
  bool datagrams = false;
  u8 changed = 0;
  if (capacity > DNS_MAX_CAPACITY || !!capacity != !!resolvers[0].endpoints)
    return VNET_API_ERROR_INVALID_VALUE;
  for (u32 i = 0; i < DNS_MAX_RESOLVERS; i++)
    {
      dns_resolver_t *next = &resolvers[i], *old = &dm->resolvers[i];
      if (next->endpoints && (!capacity || !validate_resolver (next, &datagrams)))
	return VNET_API_ERROR_INVALID_VALUE;
      dns_endpoint_t *ep;
      vec_foreach (ep, next->endpoints)
	{
	  int rv = validate_route (dm, ep);
	  if (rv)
	    return rv;
	}
      if (old->timeout_ms != next->timeout_ms || !vec_is_equal (old->endpoints, next->endpoints))
	changed |= 1 << i;
    }
  if (capacity != dm->capacity)
    changed = 0xff;
  /* Requests are cached by logical resolver, while transport queues
     belong to the selected peer. Retire both ends of a changed route. */
  u8 dependencies = dns_policy.dependencies | policy->dependencies;
  bool changed_policy = !dns_policy_equal (&dns_policy, policy);
  if (changed_policy || (changed & dependencies))
    changed |= dependencies;
  if (!changed && !changed_policy)
    return 0;

  bool sync = !vlib_thread_is_main_w_barrier ();
  vlib_main_t *vm = vlib_get_main ();
  if (sync)
    vlib_worker_thread_barrier_sync (vm);
  if (!dm->workers)
    vec_validate_aligned (dm->workers, vlib_num_workers (), CLIB_CACHE_LINE_BYTES);
  u32 owners = clib_min (capacity, clib_max (1u, vlib_num_workers ()));
  int rv = dns_channels_configure (owners, resolvers, datagrams, changed);
  if (rv)
    goto done;
  /* A FIB may move between resolvers while DNS holds its last lock. */
  ref_routes (resolvers, changed, true);
  if (dm->core)
    dm->core->slots_flush (changed);
  dns_intercept_flush (changed);
  for (u32 i = 0; i < clib_max (dm->owners, owners); i++)
    {
      u32 thread = dns_owner_thread (i);
      if (capacity != dm->capacity)
	{
	  u32 share = i < owners ? capacity / owners + (i < capacity % owners) : 0;
	  reset_worker (thread, share, datagrams);
	  continue;
	}
      dns_worker_t *w = &dm->workers[thread];
      dns_flush (w, changed);
      if (!datagrams)
	hash_free (w->by_id);
      else if (!w->by_id)
	w->by_id = hash_create (w->capacity, sizeof (uword));
    }
  ref_routes (dm->resolvers, changed, false);
  for (u32 i = 0; i < DNS_MAX_RESOLVERS; i++)
    if (changed & (1 << i))
      {
	vec_free (dm->resolvers[i].endpoints);
	dm->resolvers[i] = resolvers[i];
	resolvers[i].endpoints = 0;
      }
  dns_policy_publish (policy);
  dm->owners = owners;
  dm->capacity = capacity;
  dm->datagrams = datagrams;
done:
  if (sync)
    vlib_worker_thread_barrier_release (vm);
  return rv;
}

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Mihomo IPv4 DNS resolver, intercept and Fake-IP",
};
