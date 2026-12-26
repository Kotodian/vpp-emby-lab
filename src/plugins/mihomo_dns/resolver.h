/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <vnet/vnet.h>
#include <mihomo_dns/resolve.h>

typedef struct
{
  uword occupied;
  f64 due;
} bootstrap_group_t;

typedef struct
{
  u8 name[255]; /* canonical, length-prefixed DNS labels including root */
  u16 id;
  ip4_address_t source, address;
  f64 deadline;
  u8 state;
} bootstrap_entry_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  bootstrap_entry_t *entries;
  uword *by_name, *by_id;
  bootstrap_group_t *groups;
  f64 wakeup;
  u32 capacity, pending, peak;
  u16 recent[256];
  u8 cursor;
  u16 random_ids[128];
  u32 available;
  u64 queries, joined, hits, resolved, expired, timeouts;
  u64 late, invalid, failed, full, send_errors;
} bootstrap_worker_t;

typedef struct
{
  bootstrap_worker_t *workers;
  ip4_address_t server;
  u32 capacity, timeout_ms, owners;
} bootstrap_main_t;

extern bootstrap_main_t bootstrap;
extern vlib_node_registration_t mihomo_dns_sched_node;

bool bootstrap_encode_name (const char *name, u8 *wire);
int bootstrap_channels_configure (u32 owners);
int bootstrap_send (vlib_main_t *vm, bootstrap_entry_t *entry);
u32 bootstrap_query (const bootstrap_entry_t *entry, u8 *msg);
void bootstrap_receive (vlib_main_t *vm, bootstrap_worker_t *worker, ip4_address_t local,
			const u8 *msg, u32 size);
void bootstrap_complete (vlib_main_t *vm, bootstrap_worker_t *worker, bootstrap_entry_t *entry,
			 ip4_address_t address, u32 ttl);
bootstrap_entry_t *bootstrap_pending (bootstrap_worker_t *worker, u16 id, ip4_address_t source,
				      const u8 *name, f64 now);
int bootstrap_configure (bool enable, ip4_address_t server, u32 capacity, u32 timeout);
u32 bootstrap_owner_thread (u32 index);
void bootstrap_cancel_commands (u32 thread);
int bootstrap_lookup (vlib_main_t *vm, const u8 *name, bool lookup_only,
		      mihomo_dns_result_t *result);
