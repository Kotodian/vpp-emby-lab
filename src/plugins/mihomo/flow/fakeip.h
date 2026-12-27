/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <mihomo/dpo/forward.h>
#include <vnet/sfdp/sfdp.h>
#include <vnet/fib/domain_fib.h>

typedef struct
{
  ip4_address_t base;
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
void mihomo_flow_workers_init (void);
void mihomo_sniff_wait (u32 index, u32 fib);
void mihomo_sniff_unlink (u32 index, clib_thread_index_t owner);
void mihomo_policy_invalidate (u32 fib);
void mihomo_fakeip_cleanup (u32 index, clib_thread_index_t owner);
bool mihomo_fakeip_reverse (vlib_buffer_t *b, u32 context);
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

extern mihomo_fakeip_binding_t *mihomo_fakeip_bindings;

static_always_inline bool
mihomo_fakeip_bound (u32 index)
{
  return mihomo_fakeip_bindings && mihomo_fakeip_bindings[index].handle;
}

/* Only first packets with a domain decision use a slot. Positions
   refer to the original frame until all DNS waiters have been removed. */
typedef struct
{
  mihomo_fakeip_result_t mappings[DOMAIN_FIB_BATCH_SIZE];
  domain_fib_query_t queries[DOMAIN_FIB_BATCH_SIZE];
  u16 positions[DOMAIN_FIB_BATCH_SIZE];
  u16 count;
} mihomo_fakeip_batch_t;

u16 mihomo_fakeip_output (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b,
			  sfdp_session_t *session, u32 index, mihomo_fakeip_batch_t *batch,
			  u16 pos);
bool mihomo_fakeip_flush (vlib_main_t *vm, vlib_node_runtime_t *node, mihomo_fakeip_batch_t *batch,
			  vlib_buffer_t **buffers, u16 *nexts);

#define MIHOMO_BATCHED ((u16) ~1)
#define MIHOMO_HELD    ((u16) ~0)
