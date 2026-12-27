/* SPDX-License-Identifier: Apache-2.0 */

#ifndef included_mihomo_session_pair_h
#define included_mihomo_session_pair_h

#include <vnet/session/application.h>
#include <vnet/session/application_interface.h>
#include <vnet/sfdp/sfdp.h>

/* The callback runs on the connect thread. Target and port are metadata
   in network order. The outbound supplies the peer and calls vnet_connect. */
typedef int mihomo_session_connect_fn (vnet_connect_args_t *args, const ip4_address_t *target,
				       u16 target_port);
/* Registration copies the name. The callback must live for the plugin lifetime. */
typedef int mihomo_session_register_fn (const char *name, mihomo_session_connect_fn *connect_fn);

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

mihomo_session_connect_fn *session_outbound_connect_fn (u32 outbound_index);
void pair_init (void);
u32 pair_reserve (u32 index, ip4_header_t *ip, u32 outbound_index);
void pair_unreserve (u32 index);
bool pair_bind (u32 index, session_t *s);
void pair_show (vlib_main_t *vm, u32 thread);

#endif
