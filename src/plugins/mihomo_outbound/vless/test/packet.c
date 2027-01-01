/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_outbound/vless/xudp.h>
#include <stdio.h>

#define CHECK(expr)                                                                                \
  do                                                                                               \
    {                                                                                              \
      if (!(expr))                                                                                 \
	{                                                                                          \
	  fprintf (stderr, "failed at line %d: %s\n", __LINE__, #expr);                            \
	  return 1;                                                                                \
	}                                                                                          \
    }                                                                                              \
  while (0)

static u8 wire[512];
static u32 available, offset;
static int limit;

int
mihomo_xhttp_write (u64 handle, const u8 *data, u32 size)
{
  if (limit < 0)
    return -1;
  u32 n = clib_min ((u32) limit, size);
  clib_memcpy_fast (wire + available, data, n);
  available += n;
  return n;
}

int
mihomo_xhttp_read (u64 handle, u8 *dst, u32 size)
{
  if (limit < 0)
    return -1;
  u32 n = clib_min (available - offset, size);
  clib_memcpy_fast (dst, wire + offset, n);
  offset += n;
  return n;
}

int
xh_write_packet (u64 handle, const u8 *header, u32 hlen, const u8 *data, u32 size)
{
  if (limit < hlen + size)
    return 0;
  memcpy (wire + available, header, hlen);
  memcpy (wire + available + hlen, data, size);
  available += hlen + size;
  return 1;
}

static int
test_xudp (void)
{
  vless_flow_t flow = { .handle = 0 };
  u8 storage[MIHOMO_PAIR_BLOCK_SIZE] __clib_aligned (CLIB_CACHE_LINE_BYTES)
  = { 0 };
  xudp_flow_t *x = (xudp_flow_t *) storage;
  const ip4_address_t target = { .as_u8 = { 198, 51, 100, 42 } };
  u8 uuid[16] = { 0 };
  vless_init_request (&flow, uuid, &target, clib_host_to_net_u16 (9000), 0);
  flow.request.command = VLESS_CMD_MUX;
  flow.request_size = STRUCT_OFFSET_OF (vless_ip4_request_t, dst_port);
  available = offset = 0;
  limit = 64;
  u8 data[] = { 1, 2, 3 };
  /* The packet test links the unsupported crypto implementation. Neither
     handshake state may pass a header or datagram to plain XHTTP. */
  flow.encrypted_config = 1;
  for (u32 ready = 0; ready < 2; ready++)
    {
      flow.negotiated = ready;
      CHECK (vless_write_request (&flow, 0) < 0);
      CHECK (vless_write (&flow, data, sizeof (data)) < 0);
      CHECK (xudp_write (&flow, x, data, sizeof (data)) < 0);
      CHECK (!available && !flow.request_sent && !x->sent);
    }
  flow.encrypted_config = flow.negotiated = 0;
  CHECK (vless_write_request (&flow, 0) == 1 && available == 19 && wire[18] == 3);
  limit = 18;
  CHECK (!xudp_write (&flow, x, data, 3) && !x->sent && available == 19);
  limit = 19;
  CHECK (xudp_write (&flow, x, data, 3) && wire[23] == XUDP_NEW);
  available = 2;
  wire[0] = wire[1] = 0;
  CHECK (xudp_write (&flow, x, data, 3) && wire[6] == XUDP_KEEP);
  u8 *payload;
  for (available = 0; available < 21; available++)
    CHECK (!xudp_read (&flow, x, &payload));
  CHECK (xudp_read (&flow, x, &payload) == 3 && !memcmp (payload, data, 3));
  offset = 2;
  wire[11] ^= 1; /* Wrong source port on the return path. */
  CHECK (xudp_read (&flow, x, &payload) < 0);
  x->received = 0;
  /* Keepalive followed by a compact reply without an address. */
  const u8 frames[] = { 0, 4, 0, 0, 4, 0, 0, 4, 0, 0, 2, 1, 0, 1, 42 };
  memcpy (wire, frames, sizeof (frames));
  offset = 0;
  available = sizeof (frames);
  CHECK (xudp_read (&flow, x, &payload) == 1 && !payload);
  CHECK (xudp_read (&flow, x, &payload) == 1 && payload && payload[0] == 42);
  offset = 6;
  wire[12] = 0xff;
  CHECK (xudp_read (&flow, x, &payload) < 0);
  x->received = offset = 0;
  wire[1] = 3;
  CHECK (xudp_read (&flow, x, &payload) < 0);
  return 0;
}

int
main (void)
{
  const ip4_address_t target = { .as_u8 = { 198, 51, 100, 42 } };
  const u8 expected[] = { 0,  0,  1,  2,  3, 4, 5,    6,    7, 8,   9,	10,  11,
			  12, 13, 14, 15, 0, 1, 0x12, 0x34, 1, 198, 51, 100, 42 };
  vless_flow_t flow = { .handle = 0 };
  vless_init_request (&flow, expected + 1, &target, clib_host_to_net_u16 (0x1234), 0);
  limit = -1;
  CHECK (vless_write_request (&flow, 0) < 0);
  limit = 0;
  CHECK (vless_write_request (&flow, 0) == 0 && flow.request_sent == 0);
  limit = 3;
  for (int i = 0; i < 8; i++)
    CHECK (vless_write_request (&flow, 0) == 0);
  CHECK (vless_write_request (&flow, 0) == 1);
  CHECK (available == sizeof (expected) && !memcmp (wire, expected, available));

  /* Exercise short writes on both sides of the domain length byte and
     offsets above 255 without expanding the per-flow cache line. */
  char domain[254];
  memset (domain, 'a', 253);
  domain[63] = domain[127] = domain[191] = '.';
  domain[253] = 0;
  available = 0;
  flow = (vless_flow_t){ .handle = 0 };
  vless_init_request (&flow, expected + 1, &target, clib_host_to_net_u16 (0x1234), domain);
  limit = 1;
  for (int i = 0; i < 275; i++)
    {
      if (i == 24)
	{
	  /* A lost target must not fall back to an IPv4 header or stale bytes. */
	  u32 sent = flow.request_sent;
	  CHECK (vless_write_request (&flow, 0) < 0 && flow.request_sent == sent);
	  limit = 0;
	  CHECK (!vless_write_request (&flow, domain) && flow.request_sent == sent);
	  limit = 1;
	}
      CHECK (vless_write_request (&flow, domain) == (i == 274));
    }
  CHECK (available == 276 && !memcmp (wire, expected, 21));
  CHECK (wire[21] == 2 && wire[22] == 253 && !memcmp (wire + 23, domain, 253));

  u8 dst[8];
  for (u32 addons = 0; addons <= 255; addons++)
    {
      flow = (vless_flow_t){ .handle = 0 };
      offset = 0;
      wire[0] = 0;
      wire[1] = addons;
      memset (wire + 2, 0xff, addons);
      memcpy (wire + 2 + addons, "payload", 7);
      for (available = 0; available < 2 + addons; available++)
	{
	  CHECK (vless_read_payload (&flow, dst, sizeof (dst)) == 0);
	  CHECK (!vless_response_complete (&flow));
	}
      available += 7;
      CHECK (vless_read_payload (&flow, dst, 3) == 3);
      CHECK (vless_response_complete (&flow));
      CHECK (vless_read_payload (&flow, dst + 3, 5) == 4);
      CHECK (!memcmp (dst, "payload", 7));
    }
  /* A complete response with addons and payload in one read event. */
  flow = (vless_flow_t){ .handle = 0 };
  offset = 0;
  CHECK (vless_read_payload (&flow, dst, sizeof (dst)) == 7);
  CHECK (!memcmp (dst, "payload", 7));
  flow = (vless_flow_t){ .handle = 0 };
  offset = 0;
  wire[0] = 1;
  CHECK (vless_read_payload (&flow, dst, sizeof (dst)) < 0);
  limit = -1;
  CHECK (vless_read_payload (&flow, dst, sizeof (dst)) < 0);
  return test_xudp ();
}
