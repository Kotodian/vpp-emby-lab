/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_mihomo_xhttp_h
#define included_mihomo_xhttp_h

#include <vnet/ip/ip46_address.h>
#include <vnet/session/session_types.h>

static_always_inline bool
mihomo_session_resource_error (int rv)
{
  return rv == SESSION_E_ALLOC || rv == SESSION_E_SEG_NO_SPACE || rv == SESSION_E_SEG_NO_SPACE2 ||
	 rv == SESSION_E_SEG_CREATE || rv == SESSION_E_MQ_MSG_ALLOC || rv == SESSION_E_NOPORT ||
	 rv == SESSION_E_MAX_STREAMS_HIT || rv == SESSION_E_EVENTFD_ALLOC;
}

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
  XHTTP_LOCAL_ERROR,
  XHTTP_BOUND, /* Probe-only ownership notification before READY. */
} mihomo_xhttp_event_t;

typedef void (*mihomo_xhttp_notify_t) (u64 cookie, u64 handle, mihomo_xhttp_event_t event);

/* Attach once on main under barrier after Session enable. Open copies its
 * endpoint. On success the callback owns the cookie until one terminal event
 * (EOF, FAILED or TIMEOUT). Pre-connect failures carry handle ~0. READY means
 * GET queued, so uploads may start before the peer sends response headers.
 * Call read/write/close only on the callback worker (encoded in handle high
 * 32 bits). The GET Session handle expires on close or terminal notification.
 * Callbacks run inline and must never block.
 * A short transfer means retry on READABLE/WRITABLE. Close aborts
 * and suppresses subsequent callbacks.
 */
__clib_export int mihomo_xhttp_attach (void);
__clib_export int mihomo_xhttp_open (const mihomo_xhttp_endpoint_t *ep, u64 cookie,
				     mihomo_xhttp_notify_t notify);
__clib_export int mihomo_xhttp_read (u64 handle, u8 *dst, u32 size);
__clib_export int mihomo_xhttp_write (u64 handle, const u8 *src, u32 size);
int xh_write_packet (u64 handle, const u8 *header, u32 hlen, const u8 *data, u32 size);
__clib_export void mihomo_xhttp_close (u64 handle);

int xh_probe_open (const mihomo_xhttp_endpoint_t *ep, u64 cookie, mihomo_xhttp_notify_t notify,
		   u32 deadline, u32 *dial);
/* Probe cancellation retains the cookie until the terminal notification.
   Cancel a dial on main under barrier, or a bound stream on its owner. */
void xh_probe_cancel (u32 dial, u64 cookie, session_handle_t handle);

#endif
