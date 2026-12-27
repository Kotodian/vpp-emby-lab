/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <vnet/vnet.h>
#include <mihomo_dns/resolve.h>

#define BOOT_MAX_UPSTREAMS 8

typedef enum
{
  BOOT_UDP,
  BOOT_TCP,
  BOOT_DOT,
  BOOT_DOH,
  BOOT_DOQ,
  BOOT_DOH3,
} bootstrap_transport_t;

typedef struct
{
  ip4_address_t server;
  bootstrap_transport_t transport;
  u16 port;
  char hostname[254], path[256];
} bootstrap_endpoint_t;

typedef struct
{
  uword occupied;
  f64 due;
} bootstrap_group_t;

typedef struct
{
  u8 name[255]; /* canonical, length-prefixed DNS labels including root */
  bool stream;
  u16 id, prev, next;
  u8 state, upstream, attempts;
  union
  {
    ip4_address_t source;  /* Pending request */
    ip4_address_t address; /* Ready cache entry */
  };
  f64 deadline; /* Next attempt or cache expiry on the owner wheel */
  f64 expires;	/* Absolute lookup deadline or cache expiry */
} bootstrap_entry_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  bootstrap_entry_t *entries;
  uword *by_name, *by_id;
  bootstrap_group_t *groups;
  f64 wakeup;
  u32 capacity, pending, peak, stream_base;
  u16 recent[256];
  u8 cursor, next_upstream;
  u16 random_ids[128];
  u32 available;
  u64 queries, joined, hits, resolved, expired, timeouts;
  u64 late, invalid, failed, full, send_errors;
} bootstrap_worker_t;

typedef struct
{
  bootstrap_worker_t *workers;
  bootstrap_endpoint_t *endpoints;
  bool datagrams;
  u32 capacity, timeout_ms, owners;
} bootstrap_main_t;

extern bootstrap_main_t bootstrap;
extern vlib_node_registration_t mihomo_dns_sched_node;

bool bootstrap_encode_name (const char *name, u8 *wire);
int bootstrap_channels_configure (u32 owners, bootstrap_endpoint_t *endpoints, bool datagrams);
void bootstrap_stream_queue (bootstrap_worker_t *worker, bootstrap_entry_t *entry);
void bootstrap_stream_remove (bootstrap_worker_t *worker, bootstrap_entry_t *entry);

void bootstrap_expire_entry (bootstrap_worker_t *worker, bootstrap_entry_t *entry);
int bootstrap_send (vlib_main_t *vm, bootstrap_entry_t *entry);
u32 bootstrap_query (const bootstrap_entry_t *entry, u8 *msg);
void bootstrap_receive (vlib_main_t *vm, bootstrap_worker_t *worker, ip4_address_t local,
			const u8 *msg, u32 size, bootstrap_entry_t *stream, u8 upstream, u32 age);
void bootstrap_complete (vlib_main_t *vm, bootstrap_worker_t *worker, bootstrap_entry_t *entry,
			 ip4_address_t address, u32 ttl, bool retry);
int bootstrap_configure (bootstrap_endpoint_t *endpoints, u32 capacity, u32 timeout);
u32 bootstrap_owner_thread (u32 index);
void bootstrap_cancel_commands (u32 thread);
int bootstrap_lookup (vlib_main_t *vm, const u8 *name, bool lookup_only,
		      mihomo_dns_result_t *result);
