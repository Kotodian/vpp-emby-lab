/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <stdbool.h>
#include <vppinfra/cache.h>
#include <vppinfra/string.h>

typedef struct
{
  u64 prefix, motif, mix, write;
  u16 prefix_min, prefix_max, pad_min, pad_max, small_limit;
  u8 interval, count, generator, bits_min, bits_max, g[6];
  u8 rounds, stride, offset, block, method;
  u8 policy, first_count, jitter, percent;
  u16 bucket[8], first[8];

  /* Only the initial salt block uses the scatter permutation. */
  u16 salt_len;
  u8 pos[16], mask[16], salt_block[144];
} snell_profile_t;

STATIC_ASSERT (STRUCT_OFFSET_OF (snell_profile_t, salt_len) <= 2 * CLIB_CACHE_LINE_BYTES,
	       "record profile exceeds two cache lines");

int snell_profile_init (snell_profile_t *p, const u8 *psk, u8 len, bool unshaped);
u32 snell_prefix (const snell_profile_t *p, u32 seq);
u32 snell_padding (const snell_profile_t *p, u32 seq, u32 size, u32 prefix);
void snell_fill (const snell_profile_t *p, u32 seq, u8 *out, u32 n);
void snell_mix (const snell_profile_t *p, u32 seq, u8 *pad, u32 npad, u32 cipher_len);
