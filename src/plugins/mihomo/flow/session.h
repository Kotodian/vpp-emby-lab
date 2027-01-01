/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <mihomo/mihomo.h>
#include <vnet/sfdp/sfdp.h>

/* Only the SFDP owner accesses a binding. The return feature on another
   worker reads just the published version, then hands off via SFDP. */
typedef struct
{
  u64 handle;
  ip4_address_t fake, real;
  u16 original_port, translated_port;
  u32 fib;
  u32 published;
  u16 pending : 12, resolver_id : 3, retry : 1;
  u16 udp_tail;
} mihomo_fakeip_binding_t;

/* Private to sessions admitted by mihomo-output-ip4. The generation
   distinguishes a new activation while old owners finish teardown. */
typedef struct
{
  mihomo_flow_binding_t binding;
  u32 pair_index;
  u32 generation;
  mihomo_fakeip_binding_t fakeip;
} __attribute__ ((may_alias)) mihomo_session_opaque_t;

#define MIHOMO_SESSION_OFFSET                                                                      \
  (STRUCT_SIZE_OF (sfdp_session_t, unused1) - sizeof (mihomo_session_opaque_t))

STATIC_ASSERT_SIZEOF (mihomo_session_opaque_t, 48);
STATIC_ASSERT_OFFSET_OF (mihomo_session_opaque_t, fakeip, 16);
STATIC_ASSERT (sizeof (mihomo_session_opaque_t) <= STRUCT_SIZE_OF (sfdp_session_t, unused1),
	       "Mihomo metadata exceeds SFDP storage");
STATIC_ASSERT (__alignof__ (sfdp_session_t) % __alignof__ (mihomo_session_opaque_t) == 0,
	       "Insufficient SFDP alignment");
STATIC_ASSERT ((STRUCT_OFFSET_OF (sfdp_session_t, unused1) + MIHOMO_SESSION_OFFSET) %
		   __alignof__ (mihomo_session_opaque_t) ==
		 0,
	       "Misaligned Mihomo metadata");

#define mihomo_session(s) ((mihomo_session_opaque_t *) ((s)->unused1 + MIHOMO_SESSION_OFFSET))

static_always_inline mihomo_session_opaque_t *
mihomo_flow (u32 index)
{
  return mihomo_session (sfdp_session_at_index_no_check (index));
}

static_always_inline u32
mihomo_generation (u32 tenant)
{
  return tenant < vec_len (mihomo_main.tenant_generation) ? mihomo_main.tenant_generation[tenant] :
							    0;
}
