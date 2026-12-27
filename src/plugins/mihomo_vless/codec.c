/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_vless/codec.h>

void
vless_encode (vless_codec_t *c, const u8 uuid[16], const ip4_address_t *target, u16 port)
{
  /* Version zero and no request addons. Port precedes address type. */
  *c = (vless_codec_t){ 0 };
  clib_memcpy_fast (c->request + 1, uuid, 16);
  c->request[18] = 1; /* TCP */
  clib_memcpy_fast (c->request + 19, &port, sizeof (port));
  c->request[21] = 1; /* IPv4 */
  clib_memcpy_fast (c->request + 22, target, sizeof (*target));
}

int
vless_send_header (vless_codec_t *c, const mihomo_xhttp_vft_t *io, u64 handle)
{
  int n = io->write (handle, c->request + c->sent, sizeof (c->request) - c->sent);
  if (n < 0)
    return -1;
  c->sent += n;
  return c->sent == sizeof (c->request);
}

int
vless_receive (vless_codec_t *c, const mihomo_xhttp_vft_t *io, u64 handle, u8 *dst, u32 size)
{
  /* Consume only framing here. A read ending exactly on the header boundary
     must also try the payload, as it may share the same READABLE event. */
  while (!vless_header_complete (c))
    {
      u8 header[255];
      int n = io->read (handle, header, c->received < 2 ? 2 - c->received : c->addons);
      if (n <= 0)
	return n;
      if (c->received == 2)
	c->addons -= n;
      else
	{
	  if (!c->received && header[0] != 0)
	    return -1;
	  c->received += n;
	  if (c->received == 2)
	    c->addons = header[n - 1];
	}
    }
  return io->read (handle, dst, size);
}
