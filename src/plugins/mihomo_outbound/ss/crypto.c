/* SPDX-License-Identifier: Apache-2.0 */
#include <mihomo_outbound/ss/ss.h>
#include <blake3.h>

static bool
supported (vnet_crypto_alg_t alg)
{
  vnet_crypto_ctx_t *ctx = vnet_crypto_ctx_create (alg);
  bool ok = ctx->handlers[VNET_CRYPTO_OP_TYPE_ENCRYPT][VNET_CRYPTO_HANDLER_TYPE_SIMPLE] &&
	    ctx->handlers[VNET_CRYPTO_OP_TYPE_DECRYPT][VNET_CRYPTO_HANDLER_TYPE_SIMPLE];
  vnet_crypto_ctx_destroy (vlib_get_main (), ctx);
  return ok;
}

/* Allocate only for configured algorithms, outside the pair IO callbacks. */
int
ss_crypto_init (u8 cipher, u32 n)
{
  static const vnet_crypto_alg_t aead[] = {
    [SS_AES128] = VNET_CRYPTO_ALG_AES_128_GCM,
    [SS_AES256] = VNET_CRYPTO_ALG_AES_256_GCM,
    [SS_CHACHA] = VNET_CRYPTO_ALG_CHACHA20_POLY1305,
  };
  if (ss_main.keys[cipher])
    return 0;
  if (!supported (aead[cipher]))
    return VNET_API_ERROR_INIT_FAILED;
  if (cipher != SS_CHACHA)
    {
      vnet_crypto_alg_t alg =
	cipher == SS_AES128 ? VNET_CRYPTO_ALG_AES_128_CBC : VNET_CRYPTO_ALG_AES_256_CBC;
      if (!supported (alg))
	return VNET_API_ERROR_INIT_FAILED;
      vec_validate (ss_main.blocks[cipher], vlib_get_n_threads () - 1);
      for (u32 i = 0; i < vlib_get_n_threads (); i++)
	ss_main.blocks[cipher][i] = vnet_crypto_ctx_create (alg);
    }
  vec_validate (ss_main.keys[cipher], n - 1);
  for (u32 i = 1; i < n; i++)
    {
      ss_main.keys[cipher][i].tx = vnet_crypto_ctx_create (aead[cipher]);
      ss_main.keys[cipher][i].rx = vnet_crypto_ctx_create (aead[cipher]);
    }
  return 0;
}

void
ss_hash_keys (ss_config_t *cfg)
{
  for (u32 i = 1; i < cfg->key_count; i++)
    {
      blake3_hasher h;
      blake3_hasher_init (&h);
      blake3_hasher_update (&h, ss_key (cfg, i), cfg->key_len);
      blake3_hasher_finalize (&h, cfg->hashes[i - 1], 16);
      explicit_bzero (&h, sizeof (h));
    }
}

static void
derive (const char *context, const u8 *key, u32 key_len, const u8 *salt, u32 salt_len, u8 *out)
{
  blake3_hasher h;
  blake3_hasher_init_derive_key (&h, context);
  blake3_hasher_update (&h, key, key_len);
  blake3_hasher_update (&h, salt, salt_len);
  blake3_hasher_finalize (&h, out, key_len);
  explicit_bzero (&h, sizeof (h));
}

bool
ss_set_session_key (vnet_crypto_ctx_t *ctx, const ss_config_t *cfg, const u8 *salt, u32 len)
{
  u8 key[32];
  derive ("shadowsocks 2022 session subkey", ss_user_key (cfg), cfg->key_len, salt, len, key);
  bool ok = vnet_crypto_ctx_set_cipher_key (ctx, key, cfg->key_len);
  explicit_bzero (key, sizeof (key));
  return ok;
}

bool
ss_identities (const ss_config_t *cfg, const u8 *salt, u8 *out)
{
  for (u32 i = 0; i + 1 < cfg->key_count; i++, out += 16)
    {
      u8 key[32];
      vnet_crypto_ctx_t *ctx = ss_block_ctx (cfg->cipher);
      derive ("shadowsocks 2022 identity subkey", ss_key (cfg, i), cfg->key_len, salt, cfg->key_len,
	      key);
      clib_memcpy_fast (out, cfg->hashes[i], 16);
      bool ok =
	vnet_crypto_ctx_set_cipher_key (ctx, key, cfg->key_len) && ss_block (ctx, true, out);
      explicit_bzero (key, sizeof (key));
      vnet_crypto_ctx_set_cipher_key (ctx, 0, 0);
      if (!ok)
	return false;
    }
  return true;
}
