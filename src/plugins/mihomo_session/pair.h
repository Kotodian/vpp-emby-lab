/* SPDX-License-Identifier: Apache-2.0 */

#ifndef included_mihomo_session_pair_h
#define included_mihomo_session_pair_h

#include <vnet/session/application.h>
#include <vnet/session/application_interface.h>
#include <vnet/sfdp/sfdp.h>

/* Independent pair events per interrupt dispatch. */
#define MIHOMO_PAIR_BATCH 16

/* The callback runs on the connect thread. Target and port are metadata
   in network order. The outbound supplies the peer and calls vnet_connect. */
typedef int mihomo_session_connect_fn (vnet_connect_args_t *args, const ip4_address_t *target,
				       u16 target_port);
/* Registration copies the name. The callback must live for the plugin lifetime. */
typedef int mihomo_session_register_fn (const char *name, mihomo_session_connect_fn *connect_fn);

/* Stream opens run on the client owner. READY transfers the pair to
   the callback worker until EOF, ERROR or close. No callbacks after close.
   Short transfers resume on IO. The target and port are in network order. */
typedef enum
{
  MIHOMO_STREAM_READY,
  MIHOMO_STREAM_IO,
  MIHOMO_STREAM_EOF,
  MIHOMO_STREAM_ERROR,
} mihomo_stream_event_t;

/* Look up by pair index during open or request writes.
   NULL selects the original IPv4 address. The original port always applies. */
typedef const char *mihomo_session_target_domain_fn (u32 id);

typedef void mihomo_stream_notify_fn (u32 id, mihomo_stream_event_t event);

/* Datagram adapters use a connected UDP or TCP Session. The connect thread
   prepares the endpoint, then the transport owner services whole payloads.
   A null payload only pumps IO. Return 1 on consumption, 0 on backpressure
   or -1 on failure. Set activity after authentication to refresh the SFDP
   timer. Release tolerates cancellation before prepare and failed connects. */
typedef void mihomo_wake_fn (u32 thread, u32 id);
typedef struct
{
  bool native_udp;
  bool (*enabled) (u32 config);
  void (*prepare) (u32 config, u32 id, session_endpoint_cfg_t *ep, const ip4_address_t *src,
		   u16 sport, const ip4_address_t *dst, u16 dport);
  int (*service) (u32 id, session_t *s, const u8 *payload, u32 size, bool *activity);
  /* Return false to retain the pair and its outbound until the adapter
     wakes the pair owner to retry release. */
  bool (*release) (u32 id);
} mihomo_dgram_vft_t;

/* Native TCP adapters own framing and FIFO notifications on the transport
   owner. Negative results abort. A zero read at FIN means framing is complete. */
typedef struct
{
  void (*prepare) (u32 config, u32 id, session_endpoint_cfg_t *ep, const ip4_address_t *target,
		   u16 port);
  int (*read) (u32 id, session_t *s, u8 *dst, u32 size, bool eof);
  int (*write) (u32 id, session_t *s, const u8 *src, u32 size);
  void (*release) (u32 id);
} mihomo_tcp_vft_t;

typedef struct
{
  int (*open) (u32 config, u32 id, const ip4_address_t *target, u16 port,
	       mihomo_stream_notify_fn *notify);
  int (*read) (u32 id, u8 *dst, u32 size);
  int (*write) (u32 id, const u8 *src, u32 size);
  void (*close) (u32 id);
  const mihomo_dgram_vft_t *datagram;
  const mihomo_tcp_vft_t *tcp;
} mihomo_stream_vft_t;

/* Main thread under barrier. A null VFT removes the binding. */
typedef int mihomo_session_stream_fn (const char *name, const mihomo_stream_vft_t *vft, u32 config);

typedef struct
{
  char *name;
  mihomo_session_connect_fn *connect_fn;
  const mihomo_stream_vft_t *stream;
  u32 config;
  u32 locks;
} session_outbound_t;

#define PAIRS_PER_WORKER 128

static inline u32
mihomo_pair_owner (u32 id)
{
  return (id - 1) / PAIRS_PER_WORKER;
}

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u8 *spare[4];
  u32 n_spare;
  u32 *free_slots;
  void *pending;
  u16 *outbound_refs;
} ingress_worker_t;

typedef struct
{
  ingress_worker_t *workers;
  session_outbound_t *outbounds;
  session_handle_t listener, udp_listener;
  uword *outbound_by_name;
  u32 app_index;
  u16 sniff_msg_id_base;
  dpo_type_t ingress_type;
  int (*local_accept) (u32 index);
  int (*sniff_prepare) (void);
  int (*flow_decide) (u32 index, const char *host, const char *destination, ip4_address_t *dst);
  int (*flow_domain) (u32 flow_index, char *name);
} mihomo_session_main_t;

extern mihomo_session_main_t mihomo_session_main;
extern session_cb_vft_t mihomo_session_callbacks;

bool pair_uses_outbound (u32 index);
void pair_init (void);
u32 pair_reserve (u32 index, ip4_header_t *ip, u32 outbound_index);
void pair_unreserve (u32 index);
bool pair_bind (u32 index, session_t *s);
void pair_show (vlib_main_t *vm, u32 thread);

#endif
