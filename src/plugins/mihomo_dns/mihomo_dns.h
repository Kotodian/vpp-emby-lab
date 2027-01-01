/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <mihomo_dns/resolve.h>
#include <mihomo_dns/fakeip/fakeip.h>

/* Original native callers used these state names. */
#define MIHOMO_DNS_MISSING MIHOMO_DNS_STATE_MISSING
#define MIHOMO_DNS_PENDING MIHOMO_DNS_STATE_PENDING
#define MIHOMO_DNS_READY   MIHOMO_DNS_STATE_READY

/* The aggregate DPO owns the mapping index while its pool is enabled.
   Reservation checks also cover withdrawn pools, which have no DPO.
   Pair each successful flow hold with a release on the same SFDP owner.
   Other threads may read held_name while the owner keeps the pin.
   Flow handles are opaque and must be used through this VFT. */
typedef struct
{
  int (*hold) (u8 mapping_index, ip4_address_t address, mihomo_fakeip_result_t *out);
  typeof (mihomo_fakeip_reserved) *reserved;
  typeof (mihomo_fakeip_release) *release;
  typeof (mihomo_fakeip_held_name) *held_name;
  typeof (mihomo_dns_resolve_slot) *resolve_slot;
} mihomo_dns_vft_t;
