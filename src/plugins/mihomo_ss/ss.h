/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <vnet/session/session.h>
#include <vnet/crypto/crypto.h>
#include <mihomo_session/pair.h>
#include <vppinfra/mhash.h>

enum
{
  SS_AES128 = 1,
  SS_AES256,
  SS_CHACHA,
  SS_N_CIPHERS
};
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  ip4_address_t server;
  u16 port;
  u8 cipher, key_len, key_count;
  bool udp, require_dialer;
  u8 keys[256], hashes[7][16];
  u8 name[128];
} ss_config_t;

typedef struct
{
  vnet_crypto_ctx_t *rx, *tx;
} ss_keys_t;

typedef struct
{
  vnet_crypto_ctx_t *ctx[8];
} ss_udp_keys_t;

typedef struct
{
  ss_config_t *configs;
  ss_udp_keys_t *udp_keys;
  ss_keys_t *keys[SS_N_CIPHERS];
  vnet_crypto_ctx_t **blocks[SS_N_CIPHERS];
  mihomo_session_stream_fn *set_stream;
  mihomo_session_target_domain_fn *target_domain;
  mhash_t config_by_name;
  u16 msg_id_base;
} ss_main_t;

extern ss_main_t ss_main;
extern const mihomo_dgram_vft_t ss_datagram;
extern const mihomo_tcp_vft_t ss_tcp;
void ss_udp_init (u32 n);
void ss_tcp_init (u32 n);
int ss_crypto_init (u8 cipher, u32 n);
void ss_hash_keys (ss_config_t *cfg);
bool ss_set_session_key (vnet_crypto_ctx_t *ctx, const ss_config_t *cfg, const u8 *salt, u32 len);
bool ss_identities (const ss_config_t *cfg, const u8 *salt, u8 *out);

static_always_inline ss_config_t *
ss_config (u32 index)
{
  return pool_elt_at_index (ss_main.configs, index);
}

static_always_inline const u8 *
ss_key (const ss_config_t *cfg, u32 i)
{
  return cfg->keys + i * cfg->key_len;
}

static_always_inline const u8 *
ss_user_key (const ss_config_t *cfg)
{
  return ss_key (cfg, cfg->key_count - 1);
}

static_always_inline vnet_crypto_ctx_t *
ss_ctx (u32 id, u8 cipher, bool tx)
{
  ss_keys_t *keys = &ss_main.keys[cipher][id];
  return tx ? keys->tx : keys->rx;
}

static_always_inline vnet_crypto_ctx_t *
ss_block_ctx (u8 cipher)
{
  return ss_main.blocks[cipher][vlib_get_thread_index ()];
}

static_always_inline void
ss_op_init (vnet_crypto_op_t *op, vnet_crypto_ctx_t *ctx, bool encrypt, u8 *iv, u8 *src, u8 *dst,
	    u32 len, u8 *tag)
{
  vnet_crypto_op_init (ctx, op);
  op->type = encrypt ? VNET_CRYPTO_OP_TYPE_ENCRYPT : VNET_CRYPTO_OP_TYPE_DECRYPT;
  op->iv = iv;
  op->src = src;
  op->dst = dst;
  op->len = len;
  op->aad = 0;
  op->aad_len = 0;
  op->auth = tag;
  op->auth_len = tag ? 16 : 0;
}

static_always_inline bool
ss_crypt (vnet_crypto_ctx_t *ctx, bool encrypt, u8 *iv, u8 *src, u8 *dst, u32 len, u8 *tag)
{
  vnet_crypto_op_t op;
  ss_op_init (&op, ctx, encrypt, iv, src, dst, len, tag);
  return vnet_crypto_process_ops (vlib_get_main (), &op, 0, 1) == 1 &&
	 op.status == VNET_CRYPTO_OP_STATUS_COMPLETED;
}

static_always_inline bool
ss_aead (vnet_crypto_ctx_t *ctx, bool encrypt, u8 *nonce, u8 *src, u8 *dst, u32 len)
{
  return ss_crypt (ctx, encrypt, nonce, src, dst, len, (encrypt ? dst : src) + len);
}

/* VNET CBC with a zero IV on exactly one block is the AES block primitive. */
static_always_inline bool
ss_block (vnet_crypto_ctx_t *ctx, bool encrypt, u8 *data)
{
  u8 iv[16] = {};
  return ss_crypt (ctx, encrypt, iv, data, data, 16, 0);
}
