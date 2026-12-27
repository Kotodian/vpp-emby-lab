/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <mihomo/dpo/forward.h>
#include <vnet/sfdp/sfdp.h>

typedef struct
{
  ip4_address_t base;
  u32 generation;
  u8 len;
} mihomo_fakeip_route_t;

extern mihomo_fakeip_route_t *mihomo_fakeip_routes;
extern dpo_type_t mihomo_fakeip_type;

static inline bool
mihomo_fakeip_enabled (u32 fib)
{
  return fib < vec_len (mihomo_fakeip_routes) && mihomo_fakeip_routes[fib].len;
}

bool mihomo_fakeip_conflict (u32 fib, ip4_address_t address, u8 len);
void mihomo_fakeip_prepare (void);
void mihomo_fakeip_cleanup (u32 index, clib_thread_index_t owner);
bool mihomo_fakeip_reverse (vlib_buffer_t *b, u32 context);
/* Only the SFDP owner accesses a binding. The return feature on another
   worker reads just the published version, then hands off via SFDP. */
typedef struct
{
  u64 handle;
  ip4_address_t fake, real;
  union
  {
    struct
    {
      u16 original_port, translated_port;
    };
    u8 resolver_id;
  };
  u32 fib;
  u32 published;
  u32 pending;
} mihomo_fakeip_binding_t;

extern mihomo_fakeip_binding_t *mihomo_fakeip_bindings;

static_always_inline bool
mihomo_fakeip_bound (u32 index)
{
  return mihomo_fakeip_bindings && mihomo_fakeip_bindings[index].handle;
}

u16 mihomo_fakeip_output (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b,
			  sfdp_session_t *session, u32 index);

#define MIHOMO_HELD ((u16) ~0)
