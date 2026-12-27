/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_vless/vless.h>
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
  return 0;
}
