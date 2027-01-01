/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <mihomo_outbound/vless/vless.h>

/* Each SFDP tuple owns one Mux session (id zero) on a dedicated XHTTP
   stream. Its lifetime is limited to that stream. */
enum
{
  XUDP_NEW = 1,
  XUDP_KEEP = 2,
  XUDP_KEEPALIVE = 4,
  XUDP_DATA = 1,
  XUDP_NETWORK = 2,
  XUDP_MAX_META = 512,
  XUDP_MAX_PAYLOAD = 8192,
};

typedef CLIB_PACKED (struct {
  u16 length;
  u16 session;
  u8 status;
  u8 options;
  u8 network;
  u16 port;
  u8 type;
  ip4_address_t ip;
  u16 size;
}) xudp_header_t;

STATIC_ASSERT_SIZEOF (xudp_header_t, 16);

/* Stored in the pair's existing download block. Only the XHTTP owner
   touches the partial frame, including across short reads. */
typedef struct
{
  const mihomo_packet_codec_t *codec;
  mihomo_tuple_t client;
  u16 received;
  bool sent;
  u8 frame[];
} xudp_flow_t;

STATIC_ASSERT (sizeof (xudp_flow_t) + XUDP_MAX_META + XUDP_MAX_PAYLOAD + 4 <=
		 MIHOMO_PAIR_BLOCK_SIZE,
	       "XUDP frame exceeds pair block");

static inline int
xudp_write (vless_flow_t *f, xudp_flow_t *x, const u8 *data, u32 size)
{
  xudp_header_t header = {
    .length = clib_host_to_net_u16 (sizeof (header) - 4),
    .status = x->sent ? XUDP_KEEP : XUDP_NEW,
    .options = XUDP_DATA,
    .network = XUDP_NETWORK,
    .port = f->request.dst_port,
    .type = VLESS_ADDRESS_IP4,
    .ip = f->request.dst_address,
    .size = clib_host_to_net_u16 (size),
  };
  int rv;
  if (f->encrypted_config)
    {
      if (!f->negotiated)
	return -1;
      rv = vless_crypto_packet (f->crypto, f->handle, (const u8 *) &header, sizeof (header), data,
				size);
    }
  else
    rv = xh_write_packet (f->handle, (const u8 *) &header, sizeof (header), data, size);
  if (rv > 0)
    x->sent = true;
  return rv;
}

static inline int
xudp_fill (vless_flow_t *f, xudp_flow_t *x, u32 end)
{
  if (x->received >= end)
    return 1;
  int n = vless_read_payload (f, x->frame + x->received, end - x->received);
  if (n <= 0)
    return n;
  x->received += n;
  return x->received == end;
}

/* Return zero for a partial frame, negative for a terminal protocol error,
   or positive for one consumed frame. Control frames have no payload. */
static inline int
xudp_read (vless_flow_t *f, xudp_flow_t *x, u8 **payload)
{
  *payload = 0;
  int rv = xudp_fill (f, x, 2);
  if (rv <= 0)
    return rv;
  const xudp_header_t *h = (const xudp_header_t *) x->frame;
  u32 meta = clib_net_to_host_u16 (h->length);
  if (meta < 4 || meta > XUDP_MAX_META)
    return -1;
  rv = xudp_fill (f, x, 2 + meta);
  if (rv <= 0)
    return rv;
  if (h->session || (h->status != XUDP_KEEP && h->status != XUDP_KEEPALIVE) ||
      (h->options & ~XUDP_DATA))
    return -1;
  if (h->status == XUDP_KEEP && meta > 4 &&
      (meta < 12 || h->network != XUDP_NETWORK || h->type != VLESS_ADDRESS_IP4 ||
       h->port != f->request.dst_port || h->ip.as_u32 != f->request.dst_address.as_u32))
    return -1;
  if (!(h->options & XUDP_DATA))
    {
      x->received = 0;
      return 1;
    }
  rv = xudp_fill (f, x, 4 + meta);
  if (rv <= 0)
    return rv;
  u32 size = ((u32) x->frame[2 + meta] << 8) | x->frame[3 + meta];
  if (size > XUDP_MAX_PAYLOAD)
    return -1;
  rv = xudp_fill (f, x, 4 + meta + size);
  if (rv <= 0)
    return rv;
  x->received = 0;
  if (!size || h->status == XUDP_KEEPALIVE)
    return 1;
  *payload = x->frame + 4 + meta;
  return size;
}
