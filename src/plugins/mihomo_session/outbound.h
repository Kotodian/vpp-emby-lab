/* SPDX-License-Identifier: Apache-2.0 */

#ifndef included_mihomo_session_outbound_h
#define included_mihomo_session_outbound_h

#include <stdbool.h>
#include <vnet/ip/ip4_packet.h>

/* Fixed API strings are nonempty, terminated and zero padded. */
static inline bool
mihomo_valid_field (const u8 *field, u32 size, const char *forbidden)
{
  const char *s = (const char *) field;
  u32 len = strnlen (s, size);
  if (!len || len == size || (forbidden && strpbrk (s, forbidden)))
    return false;
  for (u32 i = len + 1; i < size; i++)
    if (field[i])
      return false;
  return true;
}

static inline bool
mihomo_valid_endpoint (const ip4_address_t *ip, u16 port)
{
  return port && ip->as_u32 && !ip4_address_is_multicast (ip) &&
	 !ip4_address_is_global_broadcast (ip);
}

#endif
