/* SPDX-License-Identifier: Apache-2.0 */
#include <vnet/fib/domain_fib.h>

static_always_inline u32
lookup_suffix (domain_fib_index_t *t, const u32 *rank, const u8 *name, u32 len, u32 best)
{
  if (t->suffix_lengths[len >> 6] & (1ULL << (len & 63)))
    {
      u32 id = domain_fib_find_key (t, DOMAIN_FIB_SUFFIX, name, len);
      if (id != ~0)
	best = clib_min (best, rank[id]);
    }
  return best;
}

CLIB_MARCH_FN (domain_fib_suffix, u32, domain_fib_index_t *t, const u32 *rank, const u8 *name, u32 len,
	       u32 best)
{
  best = lookup_suffix (t, rank, name, len, best);
  for (u32 i = 0; i < len && best;)
    {
      u64 dots;
      u32 width;
#if defined(CLIB_HAVE_VEC512)
      if (len - i >= 64)
	{
	  dots = u8x64_is_equal_mask (u8x64_load_unaligned ((u8 *) name + i), u8x64_splat ('.'));
	  width = 64;
	}
      else
#endif
#if defined(CLIB_HAVE_VEC256)
	if (len - i >= 32)
	{
	  dots =
	    u8x32_msb_mask ((u8x32) (u8x32_load_unaligned ((u8 *) name + i) == u8x32_splat ('.')));
	  width = 32;
	}
      else
#endif
#if defined(CLIB_HAVE_VEC128) && defined(CLIB_HAVE_VEC128_MSB_MASK)
	if (len - i >= 16)
	{
	  dots =
	    u8x16_msb_mask ((u8x16) (u8x16_load_unaligned ((u8 *) name + i) == u8x16_splat ('.')));
	  width = 16;
	}
      else
#endif
	{
	  dots = name[i] == '.';
	  width = 1;
	}
      while (dots)
	{
	  u32 offset = i + count_trailing_zeros (dots) + 1;
	  best = lookup_suffix (t, rank, name + offset, len - offset, best);
	  dots &= dots - 1;
	}
      i += width;
    }
  return best;
}
