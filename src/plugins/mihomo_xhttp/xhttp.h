/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_mihomo_xhttp_h
#define included_mihomo_xhttp_h

#include <vnet/ip/ip46_address.h>
#include <vlib/unix/plugin.h>

#define MIHOMO_XHTTP_ABI 1

typedef struct
{
  ip46_address_t ip;
  u16 port; /* network order */
  bool is_ip4;
  char hostname[256];
  char path[1024];
} mihomo_xhttp_endpoint_t;

typedef enum
{
  XHTTP_READY,
  XHTTP_READABLE,
  XHTTP_WRITABLE,
  XHTTP_EOF,
  XHTTP_FAILED,
  XHTTP_TIMEOUT,
} mihomo_xhttp_event_t;

typedef void (*mihomo_xhttp_notify_t) (u64 cookie, u64 handle, mihomo_xhttp_event_t event);

typedef struct
{
  u32 parents, peak_parents, max_parents;
  u32 streams, peak_streams, max_streams;
  u32 peak_rx_fifo, peak_tx_fifo;
  u64 allocation_failures, blocked, reused, failed, timed_out;
} mihomo_xhttp_stats_t;

/* Attach once on main under barrier after Session enable. Open copies its
 * endpoint. On success the callback owns the cookie until one terminal event
 * (EOF, FAILED or TIMEOUT). Pre-connect failures carry handle ~0. READY means
 * GET queued, so uploads may start before the peer sends response headers.
 * Call read/write/close only on the callback worker (encoded in handle high
 * 32 bits). The GET Session handle expires on close or terminal notification.
 * Callbacks run inline and must never block.
 * A short transfer means retry on READABLE/WRITABLE. Close aborts
 * and suppresses subsequent callbacks. Read remote stats only under the main barrier.
 */
typedef struct
{
  u32 version, size;
  int (*attach) (void);
  int (*open) (const mihomo_xhttp_endpoint_t *, u64 cookie, mihomo_xhttp_notify_t);
  int (*read) (u64 handle, u8 *dst, u32 size);
  int (*write) (u64 handle, const u8 *src, u32 size);
  void (*close) (u64 handle);
  int (*stats) (u32 thread, mihomo_xhttp_stats_t *);
} mihomo_xhttp_vft_t;

static inline const mihomo_xhttp_vft_t *
mihomo_xhttp_get (void)
{
  const mihomo_xhttp_vft_t *(*get) (void) =
    vlib_get_plugin_symbol ("mihomo_xhttp_plugin.so", "mihomo_xhttp_vft_get");
  const mihomo_xhttp_vft_t *v = get ? get () : 0;
  return v && v->version == MIHOMO_XHTTP_ABI && v->size >= sizeof (*v) ? v : 0;
}

#endif
