/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <vnet/ip/ip.h>

enum
{
  MIHOMO_DNS_STATE_MISSING = 0,
  MIHOMO_DNS_STATE_PENDING = 1,
  MIHOMO_DNS_STATE_READY = 2,
};

typedef struct
{
  u8 state;
  ip4_address_t address;
  u64 remaining_ms;
} mihomo_dns_result_t;

/* Call on the current packet thread with an ASCII, NUL-terminated hostname.
   Poll on that same thread with lookup_only. The caller owns the snapshot.
   Threads without a share of the configured capacity return LIMIT_EXCEEDED.
   Select a configured resolver ID (0..7). The legacy entry point uses ID 0. */
__clib_export int mihomo_dns_resolve_in (vlib_main_t *vm, u8 resolver_id, const char *name,
					 bool lookup_only, mihomo_dns_result_t *result);
__clib_export int mihomo_dns_resolve (vlib_main_t *vm, const char *name, bool lookup_only,
				      mihomo_dns_result_t *result);
