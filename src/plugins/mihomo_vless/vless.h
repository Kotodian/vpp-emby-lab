/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_mihomo_vless_h
#define included_mihomo_vless_h

#include <mihomo_session/pair.h>
#include <mihomo_vless/xhttp/xhttp.h>
#include <mihomo_vless/encryption.h>

#define VLESS_VERSION	     0
#define VLESS_CMD_TCP	     1
#define VLESS_CMD_MUX	     3
#define VLESS_ADDRESS_IP4    1
#define VLESS_ADDRESS_DOMAIN 2

/* IPv4 TCP request without addons. Session supplies both destination
   fields in network byte order. */
typedef CLIB_PACKED (struct {
  u8 version;
  u8 uuid[16];
  u8 addons_len;
  u8 command;
  u16 dst_port;
  u8 address_type;
  union
  {
    ip4_address_t dst_address;
    u8 domain_len;
  };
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
  u16 request_sent;
  u16 request_size;
  u8 response_received;
  u8 addons_left;
  u8 failed : 1, blocked : 1, negotiated : 1;
  u32 encrypted_config; /* One-based pool index, pinned through the handshake. */
  vless_crypto_t *crypto;
} vless_flow_t;

STATIC_ASSERT_SIZEOF (vless_flow_t, CLIB_CACHE_LINE_BYTES);
STATIC_ASSERT_OFFSET_OF (vless_flow_t, handle, 0);
STATIC_ASSERT_OFFSET_OF (vless_flow_t, request, sizeof (u64) + sizeof (mihomo_stream_notify_fn *));

static inline void
vless_init_request (vless_flow_t *f, const u8 uuid[16], const ip4_address_t *target, u16 port,
		    const char *domain)
{
  vless_ip4_request_t *req = &f->request;
  f->request_size = sizeof (*req);
  req->version = VLESS_VERSION;
  clib_memcpy_fast (req->uuid, uuid, sizeof (req->uuid));
  req->addons_len = 0;
  req->command = VLESS_CMD_TCP;
  req->dst_port = port;
  req->address_type = VLESS_ADDRESS_IP4;
  req->dst_address = *target;
  if (domain)
    {
      req->address_type = VLESS_ADDRESS_DOMAIN;
      req->domain_len = strlen (domain);
      f->request_size = STRUCT_OFFSET_OF (vless_ip4_request_t, dst_address) + 1 + req->domain_len;
    }
}

static inline int
vless_write (vless_flow_t *f, const u8 *data, u32 size)
{
  if (f->encrypted_config)
    return f->negotiated ? vless_crypto_write (f->crypto, f->handle, data, size) : -1;
  return mihomo_xhttp_write (f->handle, data, size);
}

static inline int
vless_read (vless_flow_t *f, u8 *data, u32 size)
{
  if (f->encrypted_config)
    return f->negotiated ? vless_crypto_read (f->crypto, f->handle, data, size) : -1;
  return mihomo_xhttp_read (f->handle, data, size);
}

static inline int
vless_write_request (vless_flow_t *f, const char *domain)
{
  bool named = f->request.address_type == VLESS_ADDRESS_DOMAIN;
  if (named && !domain)
    return -1;
  const u8 *data = (const u8 *) &f->request;
  /* A domain replaces the four address octets with a length and name.
     Complete both spans on the same event unless XHTTP applies backpressure. */
  u32 header = named ? STRUCT_OFFSET_OF (vless_ip4_request_t, dst_address) + 1 : f->request_size;
  if (f->request_sent < header)
    {
      int written = vless_write (f, data + f->request_sent, header - f->request_sent);
      if (written < 0)
	return written;
      f->request_sent += written;
      if (f->request_sent < header)
	return 0;
    }
  if (!named)
    return 1;
  u32 offset = f->request_sent - header;
  int n = vless_write (f, (const u8 *) domain + offset, f->request_size - f->request_sent);
  if (n < 0)
    return n;
  f->request_sent += n;
  return f->request_sent == f->request_size;
}

static inline bool
vless_response_complete (const vless_flow_t *f)
{
  return f->response_received == sizeof (f->response) && !f->addons_left;
}

static inline int
vless_read_payload (vless_flow_t *f, u8 *dst, u32 size)
{
  if (!size)
    return 0;
  if (f->response_received < sizeof (f->response))
    {
      u8 *header = (u8 *) &f->response;
      int n =
	vless_read (f, header + f->response_received, sizeof (f->response) - f->response_received);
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
      int n = vless_read (f, dst, clib_min (size, f->addons_left));
      if (n <= 0)
	return n;
      f->addons_left -= n;
    }
  return vless_read (f, dst, size);
}

/* A probe owns a private VLESS request and a snapshot of the transport
   endpoint. It shares the production XHTTP pool and framing functions. */
typedef struct
{
  int (*prepare) (const u8 *name, vless_flow_t *flow, mihomo_xhttp_endpoint_t *ep,
		  const ip4_address_t *target, u16 port, const char *domain);
  typeof (xh_probe_open) *open;
  typeof (xh_probe_cancel) *cancel;
  typeof (vless_write_request) *request;
  typeof (vless_write) *write;
  typeof (vless_read_payload) *read;
  typeof (mihomo_xhttp_close) *close;
  void (*cleanup) (vless_flow_t *flow);
  void (*unpin) (vless_flow_t *flow);
} vless_probe_vft_t;

#endif
