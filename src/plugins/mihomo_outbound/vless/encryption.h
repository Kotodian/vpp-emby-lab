/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <stdbool.h>
#include <vppinfra/clib.h>

/* One cache entry per configured outbound and XHTTP owner. */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline);
  u64 expires;
  u8 ticket[16], pfs[64];
} vless_ticket_t;

typedef struct vless_crypto vless_crypto_t;

int vless_crypto_validate (const u8 *public_key);
vless_crypto_t *vless_crypto_open (u64 handle, const u8 *public_key, vless_ticket_t *ticket);
int vless_crypto_handshake (vless_crypto_t *c, u64 handle);
int vless_crypto_write (vless_crypto_t *c, u64 handle, const u8 *data, u32 size);
int vless_crypto_packet (vless_crypto_t *c, u64 handle, const u8 *header, u32 hlen, const u8 *data,
			 u32 size);
int vless_crypto_read (vless_crypto_t *c, u64 handle, u8 *dst, u32 size);
bool vless_crypto_complete (vless_crypto_t *c);
void vless_crypto_close (vless_crypto_t *c);
