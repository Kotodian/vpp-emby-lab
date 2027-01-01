/* SPDX-License-Identifier: Apache-2.0 */
#include <mihomo_outbound/snell/profile.h>
#include <stdio.h>

static u64
update (u64 hash, u8 *bytes, u32 n)
{
  for (u32 i = 0; i < n; i++)
    hash = (hash ^ bytes[i]) * 1099511628211ULL;
  return hash;
}

int
main (void)
{
  /* FNV-1a over the scattered salt and each prefix, mixed padding and
     synthetic ciphertext from MetaCubeX/mihomo Alpha 1014944feda7.
     Covers the four generators and all three mixing methods. */
  static const u64 expected[] = {
    0x29336422057d26b3ULL, 0xd88020076b88d698ULL, 0x4a30496be7edacd1ULL, 0x906ba7a310451f69ULL,
    0x0b304804f0da15d2ULL, 0x808f26077398eeb6ULL, 0x675cfb3138519e4bULL, 0x5d364da579029886ULL,
    0x0dca4e41ccb7fef4ULL, 0x1e5f81c2d9a1ccd3ULL, 0x574a6ed05d3150f4ULL, 0x0bfdad06dcfa9e40ULL,
    0x509732eefa55547fULL, 0x15dd269e9d364f4bULL, 0xf74151b81309989aULL, 0x1bd866162f075bd1ULL,
    0xb9ecc5af02b82fb4ULL, 0x0bda620b7f3a7d9aULL,
  };
  static const u32 sizes[] = { 3,  9,	 10, 1472, 250, 512, 16383, 200, 888, 1200, 513, 1212,
			       88, 1024, 75, 358,  580, 711, 1555,  29,	 256, 832,  541, 1327 };
  for (u32 k = 0; k < ARRAY_LEN (expected); k++)
    {
      snell_profile_t p;
      char key[32];
      int len = snprintf (key, sizeof (key), "test-profile-%02u", k);
      if (snell_profile_init (&p, (u8 *) key, len, false))
	return 1;
      for (u32 i = 0; i < 16; i++)
	p.salt_block[p.pos[i]] = p.mask[i] ^ "0123456789abcdef"[i];
      u64 hash = update (14695981039346656037ULL, p.salt_block, p.salt_len);
      for (u32 seq = 0; seq < ARRAY_LEN (sizes); seq++)
	{
	  u8 buffer[18432];
	  u32 prefix = snell_prefix (&p, seq);
	  u32 pad = snell_padding (&p, seq, sizes[seq], prefix);
	  u32 cipher = sizes[seq] + 16;
	  if (prefix > 128 || pad > 1460)
	    return 1;
	  snell_fill (&p, seq, buffer, prefix);
	  hash = update (hash, buffer, prefix);
	  snell_fill (&p, seq, buffer, pad);
	  for (u32 i = 0; i < cipher; i++)
	    buffer[pad + i] = i;
	  snell_mix (&p, seq, buffer, pad, cipher);
	  hash = update (hash, buffer, pad + cipher);
	}
      if (hash != expected[k])
	{
	  fprintf (stderr, "profile %u mismatch\n", k);
	  return 1;
	}
    }
  return 0;
}
