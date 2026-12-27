/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_dns/resolver.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>

bootstrap_main_t bootstrap;

static void
reset_worker (u32 thread, u32 capacity, bool datagrams)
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
  worker->next_upstream = 0;
  worker->capacity = capacity;
  worker->pending = worker->peak = 0;
  if (capacity)
    {
      pool_init_fixed (worker->entries, capacity);
      worker->by_name = hash_create_string (capacity, sizeof (uword));
      if (datagrams)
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

static bool
validate_endpoint (bootstrap_endpoint_t *ep)
{
  static const u16 ports[] = { 53, 53, 853, 443, 853, 443 };
  if (ep->transport >= ARRAY_LEN (ports) || !ep->server.as_u8[0] || ep->server.as_u8[0] >= 224)
    return false;
  if (!ep->port)
    ep->port = ports[ep->transport];
  if (ep->transport >= BOOT_DOT)
    {
      u8 wire[255];
      if (!bootstrap_encode_name (ep->hostname, wire))
	return false;
    }
  else if (ep->hostname[0])
    return false;
  if (ep->transport != BOOT_DOH && ep->transport != BOOT_DOH3)
    return !ep->path[0];
  if (!ep->path[0])
    clib_memcpy (ep->path, "/dns-query", sizeof ("/dns-query"));
  for (const char *p = ep->path; *p; p++)
    if (*p <= ' ' || *p > '~' || *p == '#')
      return false;
  return ep->path[0] == '/';
}

int
bootstrap_configure (bootstrap_endpoint_t *endpoints, u32 capacity, u32 timeout)
{
  bootstrap_main_t *bm = &bootstrap;
  bool datagrams = false;
  if (!endpoints)
    capacity = timeout = 0;
  else if (!capacity || capacity > 4096 || !timeout || timeout > 60000)
    return VNET_API_ERROR_INVALID_VALUE;
  for (u32 i = 0; i < vec_len (endpoints); i++)
    {
      bootstrap_endpoint_t *ep = &endpoints[i];
      if (!validate_endpoint (ep) ||
	  (ep->transport >= BOOT_DOT) != (endpoints[0].transport >= BOOT_DOT))
	return VNET_API_ERROR_INVALID_VALUE;
      for (u32 j = 0; j < i; j++)
	if (!memcmp (ep, &endpoints[j], sizeof (*ep)))
	  return VNET_API_ERROR_INVALID_VALUE;
      datagrams |= ep->transport == BOOT_UDP;
    }
  if (capacity == bm->capacity && timeout == bm->timeout_ms &&
      vec_is_equal (endpoints, bm->endpoints))
    return 0;

  if (!bm->workers)
    vec_validate_aligned (bm->workers, vlib_num_workers (), CLIB_CACHE_LINE_BYTES);

  u32 owners = clib_min (capacity, clib_max (1u, vlib_num_workers ()));
  int rv = bootstrap_channels_configure (owners, endpoints, datagrams);
  if (rv)
    return rv;
  for (u32 i = 0; i < clib_max (bm->owners, owners); i++)
    {
      u32 share = i < owners ? capacity / owners + (i < capacity % owners) : 0;
      reset_worker (bootstrap_owner_thread (i), share, datagrams);
    }
  bm->owners = owners;
  bm->capacity = capacity;
  vec_free (bm->endpoints);
  bm->endpoints = vec_dup (endpoints);
  bm->datagrams = datagrams;
  bm->timeout_ms = timeout;
  return 0;
}

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Mihomo IPv4 bootstrap DNS",
};
