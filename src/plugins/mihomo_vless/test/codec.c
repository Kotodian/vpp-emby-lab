/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_vless/codec.h>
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

static int
put (u64 handle, const u8 *data, u32 size)
{
  if (limit < 0)
    return -1;
  u32 n = clib_min ((u32) limit, size);
  clib_memcpy_fast (wire + available, data, n);
  available += n;
  return n;
}

static int
get (u64 handle, u8 *dst, u32 size)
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
  const mihomo_xhttp_vft_t io = { .read = get, .write = put };
  const ip4_address_t target = { .as_u8 = { 198, 51, 100, 42 } };
  const u8 expected[] = { 0,  0,  1,  2,  3, 4, 5,    6,    7, 8,   9,	10,  11,
			  12, 13, 14, 15, 0, 1, 0x12, 0x34, 1, 198, 51, 100, 42 };
  vless_codec_t c;
  vless_encode (&c, expected + 1, &target, clib_host_to_net_u16 (0x1234));
  limit = -1;
  CHECK (vless_send_header (&c, &io, 0) < 0);
  limit = 0;
  CHECK (vless_send_header (&c, &io, 0) == 0 && c.sent == 0);
  limit = 3;
  for (int i = 0; i < 8; i++)
    CHECK (vless_send_header (&c, &io, 0) == 0);
  CHECK (vless_send_header (&c, &io, 0) == 1);
  CHECK (available == sizeof (expected) && !memcmp (wire, expected, available));

  u8 dst[8];
  for (u32 addons = 0; addons <= 255; addons++)
    {
      c = (vless_codec_t){ 0 };
      offset = 0;
      wire[0] = 0;
      wire[1] = addons;
      memset (wire + 2, 0xff, addons);
      memcpy (wire + 2 + addons, "payload", 7);
      for (available = 0; available < 2 + addons; available++)
	{
	  CHECK (vless_receive (&c, &io, 0, dst, sizeof (dst)) == 0);
	  CHECK (!vless_header_complete (&c));
	}
      available += 7;
      CHECK (vless_receive (&c, &io, 0, dst, 3) == 3);
      CHECK (vless_header_complete (&c));
      CHECK (vless_receive (&c, &io, 0, dst + 3, 5) == 4);
      CHECK (!memcmp (dst, "payload", 7));
    }
  c = (vless_codec_t){ 0 };
  offset = 0;
  wire[0] = 1;
  CHECK (vless_receive (&c, &io, 0, dst, sizeof (dst)) < 0);
  limit = -1;
  CHECK (vless_receive (&c, &io, 0, dst, sizeof (dst)) < 0);
  return 0;
}
