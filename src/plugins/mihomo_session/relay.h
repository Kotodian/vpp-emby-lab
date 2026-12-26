/* SPDX-License-Identifier: Apache-2.0 */

#ifndef included_mihomo_session_relay_h
#define included_mihomo_session_relay_h

#include <vnet/session/application.h>
#include <vnet/session/application_interface.h>
#include <vnet/sfdp/sfdp.h>

#define PAIRS_PER_WORKER 128

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u64 accepted;
  u64 released;
  u64 blocked;
  u64 forwarded;
  u64 full;
  u32 *free_slots;
  void *pending;
} ingress_worker_t;

extern ingress_worker_t *workers;
extern session_handle_t listener, udp_listener;
extern u32 app_index;
extern session_cb_vft_t callbacks;
extern int (*local_accept) (u32 index);

void relay_init (void);
u32 relay_reserve (u32 index, ip4_header_t *ip);
void relay_unreserve (u32 index);
bool relay_bind (u32 index, session_t *s);
void relay_show (vlib_main_t *vm, u32 thread);

#endif
