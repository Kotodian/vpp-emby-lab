/* SPDX-License-Identifier: Apache-2.0 */
/* Wire parameters from MetaCubeX/mihomo Alpha transport/snell/v6_profile.go.
   UDP uses packet records, so stream chunk sizing never enters the schedule. */
#include <mihomo_outbound/snell/profile.h>
#include <endian.h>
#include <string.h>

/* Stable libgcrypt ABI, including systems with only the runtime package. */
extern const char *gcry_check_version (const char *);
extern int gcry_md_map_name (const char *);
extern void gcry_md_hash_buffer (int, void *, const void *, size_t);

#define GAMMA  0x9e3779b97f4a7c15ULL
#define DOMAIN 0xd6e8feb86659fd93ULL
#define EXTRA  730

static u64
scramble (u64 x)
{
  x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
  x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
  return x ^ (x >> 31);
}

static u64
derive (u64 base, u32 label, u64 seed)
{
  return scramble (base ^ (label * DOMAIN) ^ (seed + 0xa0761d6478bd642fULL));
}

static u32
sample (u64 ns, u32 label, u32 a, u32 b)
{
  u64 left = 0xe7037ed1a0b428dbULL * a + 0x8f3907f7b2b80c35ULL;
  u64 right = 0x589965cc75374cc3ULL * b + 0x33a213ec50ffe2e9ULL;
  u64 x = scramble (ns ^ left ^ right ^ (label * GAMMA));
  return x ^ (x >> 32);
}

static u32
pick (u64 ns, u32 label, u32 domain, u32 lo, u32 hi)
{
  return lo + sample (ns, label, 0, domain) % (hi - lo + 1);
}

static void
init_salt (snell_profile_t *p, u64 salt)
{
  u32 lo = pick (p->prefix, 14, 0x7053, 16, 96);
  u32 hi = clib_min (128, lo + pick (p->prefix, 15, 0x7053, 16, 160));
  p->salt_len = 16 + pick (p->prefix, 33, 0x7053, lo, hi);
  u32 rounds = pick (p->mix, 17, 0x51a7, 1, 4);
  u32 stride = pick (p->mix, 18, 0x51a7, 17, 251);
  u8 order[144];
  for (u32 i = 0; i < p->salt_len; i++)
    order[i] = i;
  for (u32 r = 0; r < rounds; r++)
    for (u32 i = 0; i < p->salt_len; i++)
      {
	u32 x = sample (salt ^ 0xdaa66d2c7ddf743fULL, 0, 0x51a7 + r, i);
	u32 j = i + x % (p->salt_len - i);
	u8 tmp = order[i];
	order[i] = order[j];
	order[j] = tmp;
      }
  for (u32 i = 0; i < 16; i++)
    {
      p->pos[i] = order[i];
      p->mask[i] = (i * stride) ^ sample (salt, 2, 0x51a7, i);
    }
  snell_fill (p, ~0, p->salt_block, p->salt_len);
}

int
snell_profile_init (snell_profile_t *p, const u8 *psk, u8 len, bool unshaped)
{
  clib_memset (p, 0, sizeof (*p));
  if (len < 12)
    return -1;
  if (unshaped)
    {
      p->salt_len = 16;
      for (u32 i = 0; i < 16; i++)
	p->pos[i] = i;
      return 0;
    }
  if (!gcry_check_version (0))
    return -1;
  int algo = gcry_md_map_name ("BLAKE2B_256");
  if (!algo)
    return -1;
  u8 input[24 + 255] = { 0x8d, 0x41, 0xa7, 0x13, 0x5c, 0xe2, 0x09, 0xbb, 0x70, 0x2f, 0xd6, 0x94,
			 0x33, 0x18, 0xc0, 0x6e, 0x4a, 0x91, 0x25, 0xfd, 0xb8, 0x03, 0x77, 0xac };
  u64 digest[4];
  clib_memcpy_fast (input + 24, psk, len);
  gcry_md_hash_buffer (algo, digest, input, 24 + len);
  explicit_bzero (input, sizeof (input));
  u64 a = le64toh (digest[2]), b = le64toh (digest[3]);
  u64 base = le64toh (digest[0]) ^ (le64toh (digest[1]) + GAMMA) ^ ((a << 17) | (a >> 47)) ^
	     ((b >> 11) | (b << 53));
  explicit_bzero (digest, sizeof (digest));
  u64 profile = derive (base, 5, 0xb46c2e7d9a1538f1ULL);
  p->prefix = derive (base, 0, 0x5d9217c083e64ab9ULL);
  p->motif = derive (base, 2, 0xa71f0c54d8396e2bULL);
  p->mix = derive (base, 16, 0xc9f4260b7d1e835aULL);
  p->write = derive (base, 28, 0x917b3c48e6a205d4ULL);
  p->generator = pick (profile, 6, 0, 0, 3);
  p->pad_min = pick (profile, 7, 0, 24, 160);
  p->pad_max = clib_min (EXTRA, p->pad_min + pick (profile, 8, 0, 160, 960));
  p->count = pick (profile, 9, 0, 2, 8);
  p->interval = pick (profile, 10, 0, 2, 11);
  p->small_limit = pick (profile, 11, 0, 96, 768);
  p->bits_min = pick (profile, 12, 0, 24, 41);
  p->bits_max = pick (profile, 13, 0, 58, 76);
  p->prefix_min = pick (p->prefix, 14, 0, 8, 80);
  p->prefix_max = clib_min (128, p->prefix_min + pick (p->prefix, 15, 0, 16, 160));
  p->method = pick (p->mix, 16, 0, 0, 2);
  p->rounds = pick (p->mix, 17, 0, 1, 3);
  p->stride = pick (p->mix, 18, 0, 2, 13);
  p->offset = pick (p->mix, 19, 0, 0, 15);
  p->block = pick (p->mix, 20, 0, 8, 64);
  p->policy = pick (p->write, 28, 0, 0, 2);
  p->first_count = pick (p->write, 29, 0, 4, 8);
  p->jitter = pick (p->write, 32, 0, 8, 96);
  p->percent = pick (p->write, 28, 0x504c, 8, 48);
  for (u32 i = 0; i < 8; i++)
    {
      p->first[i] = pick (p->write, 31, i, 360, 1460);
      p->bucket[i] = pick (p->write, 30, i, 320, 1460);
    }
  p->g[0] = pick (profile, 6, 1, 24, 128);
  p->g[1] = pick (profile, 6, 2, 16, 96);
  p->g[2] = pick (profile, 6, 3, 16, 96);
  p->g[3] = pick (profile, 6, 4, 0, 9);
  p->g[4] = pick (profile, 6, 5, 1, 8);
  p->g[5] = pick (profile, 6, 6, 7, 23);
  init_salt (p, derive (base, 3, 0x3e8a91b52740f6cdULL));
  return 0;
}

u32
snell_prefix (const snell_profile_t *p, u32 seq)
{
  if (!p->prefix_max)
    return 0;
  return p->prefix_min + sample (p->prefix, 33, seq, 0) % (1 + p->prefix_max - p->prefix_min);
}

u32
snell_padding (const snell_profile_t *p, u32 seq, u32 size, u32 prefix)
{
  if (!p->interval)
    return 0;
  u32 pad = 0;
  if (seq < p->count || size <= p->small_limit || seq % p->interval == 0)
    pad = p->pad_min + sample (p->prefix, 34, seq, size) % (1 + p->pad_max - p->pad_min);
  u32 frame = (seq ? 0 : p->salt_len) + prefix + 39 + pad + size;
  if (frame <= 1459)
    {
      u32 target =
	seq < p->first_count ? p->first[seq] : p->bucket[sample (p->write, 35, seq, frame) % 8];
      if (p->policy == 2)
	target = target - p->jitter + sample (p->write, 36, seq, 0) % (2 * p->jitter + 1);
      u32 spread = frame * p->percent / 100;
      if (!(sample (p->write, 35, seq, spread) & 1))
	target += spread;
      else if (target > spread / 2)
	target -= spread / 2;
      while (target < frame)
	{
	  u32 next = p->bucket[sample (p->write, 37, seq, target) % 8];
	  target = next > target ? next : target + p->pad_max;
	}
      pad += clib_min (EXTRA, target - frame);
    }
  /* The only first record is the 3..258 byte UDP handshake. */
  if (!seq && p->salt_len + prefix + pad < 208)
    pad = 208 - p->salt_len - prefix;
  return pad;
}

static void
sample_bytes (u64 ns, u32 label, u32 seq, u8 *out, u32 n)
{
  u64 seed = ns ^ (seq * DOMAIN + 0xb57de1f3f82cb33fULL) ^ (label * 0xa24baed4963ee407ULL) ^
	     (n * 0x165667b19e3779f9ULL + 0x0d4cd3e7b14a36d7ULL);
  for (u32 i = 0; i < n; i += 8)
    {
      seed += GAMMA;
      u64 block = htole64 (scramble (seed));
      clib_memcpy_fast (out + i, &block, clib_min (8, n - i));
    }
}

void
snell_fill (const snell_profile_t *p, u32 seq, u8 *out, u32 n)
{
  if (!n)
    return;
  sample_bytes (p->prefix, 0, seq, out, n);
  const u8 *g = p->g;
  u8 motif[32];
  u32 row = 0;
  if (p->generator == 3)
    sample_bytes (p->motif, 2, seq, motif, 32);
  if (!p->generator)
    {
      u32 bits = p->bits_min + sample (p->prefix, 1, seq, 0) % (1 + p->bits_max - p->bits_min);
      row = (bits * 8 + 50) / 100;
    }
  for (u32 i = 0; i < n; i++)
    {
      u8 v = out[i], raw = v + i;
      switch (p->generator)
	{
	case 0:
	  {
	    /* The negotiated bit percentages select rows 2 through 6. */
	    static const u8 patterns[5][16] = {
	      { 3, 5, 9, 17, 33, 65, 129, 6, 10, 18, 34, 66, 130, 12, 24, 36 },
	      { 7, 11, 19, 35, 67, 131, 13, 25, 49, 97, 193, 14, 28, 56, 112, 224 },
	      { 15, 23, 39, 71, 135, 27, 51, 99, 195, 29, 57, 113, 225, 60, 120, 240 },
	      { 248, 244, 236, 220, 188, 124, 242, 230, 206, 158, 62, 241, 227, 199, 143, 31 },
	      { 252, 250, 246, 238, 222, 190, 126, 249, 245, 237, 221, 189, 125, 243, 231, 219 }
	    };
	    u8 x = patterns[row - 2][(raw ^ v) & 15];
	    u32 shift = (raw ^ (v >> 4)) & 7;
	    out[i] = (x << shift) | (x >> (8 - shift));
	    break;
	  }
	case 1:
	  {
	    u32 bucket = v % (g[0] + g[1] + g[2]);
	    if (bucket < g[0])
	      out[i] = 32 + raw % 95;
	    else if (bucket < g[0] + g[1])
	      out[i] = 128 + ((v ^ i) & 63);
	    else
	      out[i] = 192 + ((v + 7 * i) & 63);
	    break;
	  }
	case 2:
	  out[i] = ((v + (i & 3) * 16 + 48) & 240) | (((v & 15) + g[3] + (i & 1)) % 10);
	  break;
	case 3:
	  if (i % g[5] < g[5] - 3)
	    out[i] = ((g[4] + 3) * i) ^ motif[i % (4 * g[4])];
	  else if (i % g[5] < g[5] - 1)
	    out[i] = 48 + v % 10;
	  break;
	}
    }
}

void
snell_mix (const snell_profile_t *p, u32 seq, u8 *pad, u32 npad, u32 cipher_len)
{
  if (!npad)
    return;
  u8 *cipher = pad + npad;
  u32 n = clib_min (npad, cipher_len);
  for (u32 r = 0; r < p->rounds; r++)
    {
      u32 width = 1, step = p->stride + r;
      u64 start = p->offset;
      if (p->method == 2)
	start += sample (p->mix, 3, seq, r);
      if (p->method == 1)
	{
	  width = p->block;
	  step = width * 2;
	  start = (r & 1) * width;
	}
      for (u32 i = start % step; i + width <= n; i += step)
	for (u32 j = i; j < i + width; j++)
	  {
	    u8 tmp = pad[j];
	    pad[j] = cipher[j];
	    cipher[j] = tmp;
	  }
    }
}
