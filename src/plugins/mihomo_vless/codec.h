/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_mihomo_vless_codec_h
#define included_mihomo_vless_codec_h

#include <mihomo_xhttp/xhttp.h>

typedef struct
{
  u8 request[26];
  u8 sent;
  u8 received;
  u8 addons;
} vless_codec_t;

void vless_encode (vless_codec_t *c, const u8 uuid[16], const ip4_address_t *target, u16 port);
int vless_send_header (vless_codec_t *c, const mihomo_xhttp_vft_t *io, u64 handle);
int vless_receive (vless_codec_t *c, const mihomo_xhttp_vft_t *io, u64 handle, u8 *dst, u32 size);

static inline bool
vless_header_complete (const vless_codec_t *c)
{
  return c->received == 2 && !c->addons;
}

#endif
