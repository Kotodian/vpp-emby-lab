/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <mihomo_dns/resolve.h>
#include <mihomo/proxy/stream.h>

typedef enum
{
  DNS_ROUTE_DIRECT,
  DNS_ROUTE_GROUP,
  DNS_ROUTE_POLICY,
  DNS_ROUTE_OUTBOUND,
} dns_route_type_t;

/* Only the target index is pinned. Rules and group selections remain live. */
typedef struct
{
  u32 index;
  dns_route_type_t type;
  bool use_hostname;
} dns_route_t;

typedef struct
{
  int (*resolve) (u32 table_id, const u8 *name, ip4_address_t address, u16 port,
		  const char *hostname, dns_route_t *route);
  void (*ref) (const dns_route_t *route, bool acquire);
  int (*select) (const dns_route_t *route, ip4_address_t address, u16 port, const char *hostname,
		 mihomo_stream_route_t *stream);
  mihomo_dns_slot_done_fn *slot_done;
  mihomo_dns_slots_flush_fn *slots_flush;
  int (*fakeip_route) (bool add, u8 mapping_index, u32 table, ip4_address_t base, u8 len);
} mihomo_dns_core_t;
