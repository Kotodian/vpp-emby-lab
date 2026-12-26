/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <mihomo_dns/mihomo_dns.api_types.h>

typedef struct
{
  u8 name[255]; /* canonical, length-prefixed DNS labels including root */
  u16 id;
  ip4_address_t source, address;
  f64 deadline;
  vl_api_mihomo_dns_state_t state;
} bootstrap_entry_t;

typedef struct
{
  /* Only main owns entries and queued buffers. Workers read the handoff
     index and generation under the API worker barrier. */
  u32 handoff_index, generation;
  u32 *replies;
  u64 handoff_drops, queue_drops;
  bootstrap_entry_t *entries;
  ip4_address_t server;
  u16 port;
  u32 timeout_ms, in_use, pending, peak;
  u64 queries, joined, hits, resolved, expired, timeouts;
  u64 late, invalid, failed, full, send_errors;
} bootstrap_main_t;

extern bootstrap_main_t bootstrap;
extern vlib_node_registration_t mihomo_dns_input_node, mihomo_dns_process_node;

void bootstrap_enable_handoff (void);
void bootstrap_receive (vlib_buffer_t *b, f64 now);

int bootstrap_send (vlib_main_t *vm, bootstrap_entry_t *entry);
void bootstrap_remove (bootstrap_entry_t *entry);
void bootstrap_expire (bootstrap_entry_t *entry, f64 now);

static inline u8
dns_lower (u8 c)
{
  return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
}
