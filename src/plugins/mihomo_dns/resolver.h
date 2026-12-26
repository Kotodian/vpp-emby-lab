/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <vnet/vnet.h>
#include <mihomo_dns/mihomo_dns.h>
#include <vppinfra/tw_timer_4t_3w_256sl.h>

#define BOOTSTRAP_TICK 0.0005

typedef struct
{
  u8 name[255]; /* canonical, length-prefixed DNS labels including root */
  u16 id;
  ip4_address_t source, address;
  f64 deadline;
  u32 timer;
  vl_api_mihomo_dns_state_t state;
} bootstrap_entry_t;

typedef struct
{
  u32 client_index, context;
  u8 name[255];
  bool lookup_only;
  int rv;
  mihomo_dns_result_t result;
} bootstrap_command_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  bootstrap_entry_t *entries;
  uword *by_name, *by_id;
  tw_timer_wheel_4t_3w_256sl_t *wheel;
  bootstrap_command_t *commands;
  u32 completed;
  u32 capacity, pending, peak;
  u16 port, recent[256];
  u8 cursor;
  u64 queries, joined, hits, resolved, expired, timeouts;
  u64 late, invalid, failed, full, send_errors, handoff_drops;
} bootstrap_worker_t;

typedef struct
{
  bootstrap_worker_t *workers;
  uword *owner_by_port;
  ip4_address_t server;
  u32 capacity, timeout_ms, owners, handoff_index;
  u64 queue_drops;
} bootstrap_main_t;

extern bootstrap_main_t bootstrap;
extern vlib_node_registration_t mihomo_dns_input_node, mihomo_dns_sched_node;

bool bootstrap_encode_name (const char *name, u8 *wire);
int bootstrap_send (vlib_main_t *vm, bootstrap_worker_t *worker, bootstrap_entry_t *entry);
void bootstrap_complete (vlib_main_t *vm, bootstrap_worker_t *worker, bootstrap_entry_t *entry,
			 ip4_address_t address, u32 ttl);
void bootstrap_timeout (bootstrap_worker_t *worker, bootstrap_entry_t *entry);
void bootstrap_run_commands (vlib_main_t *vm, bootstrap_worker_t *worker);
int bootstrap_lookup (vlib_main_t *vm, const u8 *name, bool lookup_only,
		      mihomo_dns_result_t *result);

static inline u8
dns_lower (u8 c)
{
  return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
}
