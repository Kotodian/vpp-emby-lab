/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_mihomo_vless_h
#define included_mihomo_vless_h

#include <mihomo_session/pair.h>
#include <mihomo_xhttp/xhttp.h>

#define VLESS_VERSION	  0
#define VLESS_CMD_TCP	  1
#define VLESS_ADDRESS_IP4 1

/* IPv4 TCP request without addons. Session supplies both destination
   fields in network byte order. */
typedef CLIB_PACKED (struct {
  u8 version;
  u8 uuid[16];
  u8 addons_len;
  u8 command;
  u16 dst_port;
  u8 address_type;
  ip4_address_t dst_address;
}) vless_ip4_request_t;

typedef struct
{
  u8 version;
  u8 addons_len;
} vless_response_t;

STATIC_ASSERT_SIZEOF (vless_ip4_request_t, 26);
STATIC_ASSERT_OFFSET_OF (vless_ip4_request_t, dst_port, 19);
STATIC_ASSERT_OFFSET_OF (vless_ip4_request_t, dst_address, 22);
STATIC_ASSERT_SIZEOF (vless_response_t, 2);

/* The Session pair pins this slot through the final notification. Only
   the callback owner accesses it after open publishes the XHTTP dial. */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u64 handle;
  mihomo_stream_notify_fn *notify;
  vless_ip4_request_t request;
  vless_response_t response;
  u8 request_sent;
  u8 response_received;
  u8 addons_left;
  bool failed;
  bool blocked;
} vless_flow_t;

STATIC_ASSERT_SIZEOF (vless_flow_t, CLIB_CACHE_LINE_BYTES);

static inline void
vless_init_request (vless_ip4_request_t *req, const u8 uuid[16], const ip4_address_t *target,
		    u16 port)
{
  req->version = VLESS_VERSION;
  clib_memcpy_fast (req->uuid, uuid, sizeof (req->uuid));
  req->addons_len = 0;
  req->command = VLESS_CMD_TCP;
  req->dst_port = port;
  req->address_type = VLESS_ADDRESS_IP4;
  req->dst_address = *target;
}

static inline int
vless_write_request (vless_flow_t *f, const mihomo_xhttp_vft_t *io)
{
  const u8 *data = (const u8 *) &f->request;
  int n = io->write (f->handle, data + f->request_sent, sizeof (f->request) - f->request_sent);
  if (n < 0)
    return n;
  f->request_sent += n;
  return f->request_sent == sizeof (f->request);
}

static inline bool
vless_response_complete (const vless_flow_t *f)
{
  return f->response_received == sizeof (f->response) && !f->addons_left;
}

static inline int
vless_read_payload (vless_flow_t *f, const mihomo_xhttp_vft_t *io, u8 *dst, u32 size)
{
  if (!size)
    return 0;
  if (f->response_received < sizeof (f->response))
    {
      u8 *header = (u8 *) &f->response;
      int n = io->read (f->handle, header + f->response_received,
			sizeof (f->response) - f->response_received);
      if (n <= 0)
	return n;
      if (f->response.version != VLESS_VERSION)
	return -1;
      f->response_received += n;
      if (f->response_received < sizeof (f->response))
	return 0;
      f->addons_left = f->response.addons_len;
    }

  /* Reuse the caller's block for skipped addons. Payload may already
     be queued behind them in the same READABLE event. */
  while (f->addons_left)
    {
      int n = io->read (f->handle, dst, clib_min (size, f->addons_left));
      if (n <= 0)
	return n;
      f->addons_left -= n;
    }
  return io->read (f->handle, dst, size);
}

#endif
