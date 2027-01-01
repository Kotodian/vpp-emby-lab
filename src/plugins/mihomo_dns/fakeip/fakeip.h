/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <vnet/ip/ip.h>

typedef struct
{
  u64 handle;
  char name[254];
  u8 resolver_id;
} mihomo_fakeip_result_t;

/* Network-order address, host-order policy table. Snapshot on any packet
   thread. Only a successful hold requires exactly one release. */
__clib_export int mihomo_fakeip_lookup (u32 table_id, ip4_address_t address,
					mihomo_fakeip_result_t *out);
__clib_export int mihomo_fakeip_hold (u32 table_id, ip4_address_t address,
				      mihomo_fakeip_result_t *out);
__clib_export void mihomo_fakeip_release (u64 handle);

/* Keep the held reference through the copy, including after lease expiry.
   The caller provides 254 bytes. */
__clib_export int mihomo_fakeip_held_name (u64 handle, char *name);

/* Covers active pools and the quarantine of revoked leases. */
__clib_export bool mihomo_fakeip_reserved (u32 table_id, ip4_address_t address);

u8 mihomo_fakeip_mapping_index (u32 table_id);

/* DNS owner only (first packet thread). Positive means resolve upstream. */
int mihomo_fakeip_allocate (u8 mapping_index, const char *name, ip4_address_t *address, u32 *ttl);
