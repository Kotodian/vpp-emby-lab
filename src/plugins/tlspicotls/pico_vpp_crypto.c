/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2021 Intel and/or its affiliates.
 * Copyright (c) 2026 Cisco and/or its affiliates.
 */

#include <vnet/crypto/crypto.h>
#include <vnet/tls/tls.h>
#include <picotls/openssl.h>
#include <picotls.h>

#include <tlspicotls/pico_vpp_crypto.h>
#include <tlspicotls/tls_picotls.h>

/* picotls encrypt callbacks return void. Its synchronous caller consumes
 * this worker's error before committing any output to a FIFO. */
__thread bool picotls_crypto_failed;

static vnet_crypto_ctx_t *
picotls_crypto_ctx_create (vnet_crypto_alg_t alg, const u8 *key, u16 key_len)
{
  vnet_crypto_ctx_t *ctx = vnet_crypto_ctx_create (alg);
  if (ctx && !vnet_crypto_ctx_set_cipher_key (ctx, key, key_len))
    {
      vnet_crypto_ctx_destroy (vlib_get_main (), ctx);
      return NULL;
    }
  return ctx;
}

struct cipher_context_t
{
  ptls_cipher_context_t super;
  vnet_crypto_op_t op;
  vnet_crypto_op_type_t type;
  vnet_crypto_ctx_t *ctx;
};

struct vpp_aead_context_t
{
  ptls_aead_context_t super;
  uint8_t static_iv[PTLS_MAX_IV_SIZE];
  vnet_crypto_op_t op;
  vnet_crypto_ctx_t *ctx;
  vnet_crypto_op_type_t type;
  uint8_t iv[PTLS_MAX_IV_SIZE];
};

static void
ptls_vpp_crypto_cipher_do_init (ptls_cipher_context_t * _ctx, const void *iv)
{
  struct cipher_context_t *ctx = (struct cipher_context_t *) _ctx;

  vnet_crypto_op_init (ctx->ctx, &ctx->op);
  ctx->op.type = ctx->type;
  ctx->op.iv = (u8 *) iv;
}

static void
ptls_vpp_crypto_cipher_dispose (ptls_cipher_context_t * _ctx)
{
  struct cipher_context_t *ctx = (struct cipher_context_t *) _ctx;
  vnet_crypto_ctx_destroy (vlib_get_main (), ctx->ctx);
}

static void
ptls_vpp_crypto_cipher_encrypt (ptls_cipher_context_t * _ctx, void *output,
				const void *input, size_t _len)
{
  vlib_main_t *vm = vlib_get_main ();
  struct cipher_context_t *ctx = (struct cipher_context_t *) _ctx;

  ctx->op.src = (u8 *) input;
  ctx->op.dst = output;
  ctx->op.len = _len;

  vnet_crypto_process_ops (vm, &ctx->op, 0, 1);
  if (PREDICT_FALSE (ctx->op.status != VNET_CRYPTO_OP_STATUS_COMPLETED))
    picotls_crypto_failed = true;
}

static int
ptls_vpp_crypto_cipher_setup_crypto (ptls_cipher_context_t *_ctx, int is_enc, const void *key,
				     vnet_crypto_alg_t alg)
{
  struct cipher_context_t *ctx = (struct cipher_context_t *) _ctx;
  ctx->ctx = picotls_crypto_ctx_create (alg, key, _ctx->algo->key_size);
  if (!ctx->ctx)
    return PTLS_ERROR_LIBRARY;
  ctx->type = is_enc ? VNET_CRYPTO_OP_TYPE_ENCRYPT : VNET_CRYPTO_OP_TYPE_DECRYPT;
  ctx->super.do_dispose = ptls_vpp_crypto_cipher_dispose;
  ctx->super.do_init = ptls_vpp_crypto_cipher_do_init;
  ctx->super.do_transform = ptls_vpp_crypto_cipher_encrypt;
  return 0;
}

static size_t
ptls_vpp_crypto_aead_decrypt (ptls_aead_context_t *_ctx, void *_output, const void *input,
			      size_t inlen, uint64_t seq, const void *aad, size_t aadlen)
{
  vlib_main_t *vm = vlib_get_main ();
  struct vpp_aead_context_t *ctx = (struct vpp_aead_context_t *) _ctx;
  size_t tag_size = ctx->super.algo->tag_size;
  if (PREDICT_FALSE (inlen < tag_size))
    return SIZE_MAX;

  vnet_crypto_op_init (ctx->ctx, &ctx->op);
  ctx->op.type = ctx->type;
  ctx->op.aad = (u8 *) aad;
  ctx->op.aad_len = aadlen;
  ctx->op.iv = ctx->iv;
  ptls_aead__build_iv (ctx->super.algo, ctx->op.iv, ctx->static_iv, seq);
  ctx->op.src = (u8 *) input;
  ctx->op.dst = _output;
  ctx->op.len = inlen - tag_size;
  ctx->op.auth_len = tag_size;
  ctx->op.auth = ctx->op.src + ctx->op.len;

  vnet_crypto_process_ops (vm, &(ctx->op), 0, 1);

  /* Authentication failures are peer controlled. picotls expects SIZE_MAX
   * and turns that into a bad-record-mac alert, so never abort here. */
  if (PREDICT_FALSE (ctx->op.status != VNET_CRYPTO_OP_STATUS_COMPLETED))
    return SIZE_MAX;

  return ctx->op.len;
}

static void
ptls_vpp_crypto_aead_get_iv (ptls_aead_context_t *_ctx, void *iv)
{
  struct vpp_aead_context_t *ctx = (struct vpp_aead_context_t *) _ctx;

  clib_memcpy (iv, ctx->static_iv, ctx->super.algo->iv_size);
}

static void
ptls_vpp_crypto_aead_set_iv (ptls_aead_context_t *_ctx, const void *iv)
{
  struct vpp_aead_context_t *ctx = (struct vpp_aead_context_t *) _ctx;

  clib_memcpy (ctx->static_iv, iv, ctx->super.algo->iv_size);
}

static void
ptls_vpp_crypto_aead_encrypt_v (ptls_aead_context_t *_ctx, void *_output, ptls_iovec_t *input,
				size_t incnt, uint64_t seq, const void *aad, size_t aadlen)
{
  vlib_main_t *vm = vlib_get_main ();
  struct vpp_aead_context_t *ctx = (struct vpp_aead_context_t *) _ctx;
  vnet_crypto_op_t *op = &ctx->op;
  vnet_crypto_op_chunk_t chunks[2];
  u8 *output = _output;
  size_t len = 0;

  vnet_crypto_op_init (ctx->ctx, op);
  op->type = ctx->type;
  op->aad = (u8 *) aad;
  op->aad_len = aadlen;
  op->iv = ctx->iv;
  ptls_aead__build_iv (ctx->super.algo, op->iv, ctx->static_iv, seq);

  /* TLS 1.3 normally supplies the payload and content type separately. */
  if (incnt == 2 && input[0].len && input[1].len &&
      ctx->ctx->handlers[op->type][VNET_CRYPTO_HANDLER_TYPE_CHAINED])
    {
      op->flags = VNET_CRYPTO_OP_FLAG_CHAINED_BUFFERS;
      op->chunk_index = 0;
      op->n_chunks = 2;
      for (u32 i = 0; i < 2; i++)
	{
	  chunks[i].src = input[i].base;
	  chunks[i].dst = output + len;
	  chunks[i].len = input[i].len;
	  len += input[i].len;
	}
    }
  else
    {
      /* Simple handlers can encrypt in place. picotls supplies either
       * disjoint input or a record already at the output address. */
      op->dst = output;
      op->src = incnt == 1 && input[0].len ? input[0].base : output;
      for (size_t i = 0; i < incnt; i++)
	{
	  if (incnt > 1 && input[i].len && input[i].base != output + len)
	    clib_memcpy_fast (output + len, input[i].base, input[i].len);
	  len += input[i].len;
	}
      op->len = len;
    }

  op->auth_len = ctx->super.algo->tag_size;
  op->auth = output + len;
  vnet_crypto_process_ops (vm, op, op->flags ? chunks : NULL, 1);
  if (PREDICT_FALSE (op->status != VNET_CRYPTO_OP_STATUS_COMPLETED))
    picotls_crypto_failed = true;
}

static void
ptls_vpp_crypto_aead_dispose_crypto (ptls_aead_context_t * _ctx)
{
  vlib_main_t *vm = vlib_get_main ();
  struct vpp_aead_context_t *ctx = (struct vpp_aead_context_t *) _ctx;

  vnet_crypto_ctx_destroy (vm, ctx->ctx);
}

static int
ptls_vpp_crypto_aead_setup_crypto (ptls_aead_context_t *_ctx, int is_enc,
				   const void *key, const void *iv,
				   vnet_crypto_alg_t alg)
{
  struct vpp_aead_context_t *ctx = (struct vpp_aead_context_t *) _ctx;
  u16 key_len = ctx->super.algo->key_size;

  ctx->ctx = picotls_crypto_ctx_create (alg, key, key_len);
  if (!ctx->ctx)
    return PTLS_ERROR_LIBRARY;
  ctx->type = is_enc ? VNET_CRYPTO_OP_TYPE_ENCRYPT : VNET_CRYPTO_OP_TYPE_DECRYPT;
  clib_memcpy (ctx->static_iv, iv, ctx->super.algo->iv_size);
  ctx->super.do_get_iv = ptls_vpp_crypto_aead_get_iv;
  ctx->super.do_set_iv = ptls_vpp_crypto_aead_set_iv;

  if (is_enc)
    {
      ctx->super.do_encrypt = ptls_aead__do_encrypt;
      ctx->super.do_encrypt_v = ptls_vpp_crypto_aead_encrypt_v;
    }
  else
    {
      ctx->super.do_decrypt = ptls_vpp_crypto_aead_decrypt;
    }
  ctx->super.dispose_crypto = ptls_vpp_crypto_aead_dispose_crypto;

  return 0;
}

static int
ptls_vpp_crypto_aes128ctr_setup_crypto (ptls_cipher_context_t * ctx,
					int is_enc, const void *key)
{
  return ptls_vpp_crypto_cipher_setup_crypto (ctx, is_enc, key, VNET_CRYPTO_ALG_AES_128_CTR);
}

static int
ptls_vpp_crypto_aes256ctr_setup_crypto (ptls_cipher_context_t * ctx,
					int is_enc, const void *key)
{
  return ptls_vpp_crypto_cipher_setup_crypto (ctx, is_enc, key, VNET_CRYPTO_ALG_AES_256_CTR);
}

static int
ptls_vpp_crypto_aead_aes128gcm_setup_crypto (ptls_aead_context_t *ctx,
					     int is_enc, const void *key,
					     const void *iv)
{
  return ptls_vpp_crypto_aead_setup_crypto (ctx, is_enc, key, iv,
					    VNET_CRYPTO_ALG_AES_128_GCM);
}

static int
ptls_vpp_crypto_aead_aes256gcm_setup_crypto (ptls_aead_context_t *ctx,
					     int is_enc, const void *key,
					     const void *iv)
{
  return ptls_vpp_crypto_aead_setup_crypto (ctx, is_enc, key, iv,
					    VNET_CRYPTO_ALG_AES_256_GCM);
}

ptls_cipher_algorithm_t ptls_vpp_crypto_aes128ctr = { "AES128-CTR",
						      PTLS_AES128_KEY_SIZE,
						      1,
						      PTLS_AES_IV_SIZE,
						      sizeof (struct cipher_context_t),
						      ptls_vpp_crypto_aes128ctr_setup_crypto };

ptls_cipher_algorithm_t ptls_vpp_crypto_aes256ctr = { "AES256-CTR",
						      PTLS_AES256_KEY_SIZE,
						      1 /* block size */,
						      PTLS_AES_IV_SIZE,
						      sizeof (struct cipher_context_t),
						      ptls_vpp_crypto_aes256ctr_setup_crypto };

ptls_aead_algorithm_t ptls_vpp_crypto_aes128gcm = { "AES128-GCM",
						    PTLS_AESGCM_CONFIDENTIALITY_LIMIT,
						    PTLS_AESGCM_INTEGRITY_LIMIT,
						    &ptls_vpp_crypto_aes128ctr,
						    NULL,
						    PTLS_AES128_KEY_SIZE,
						    PTLS_AESGCM_IV_SIZE,
						    PTLS_AESGCM_TAG_SIZE,
						    { PTLS_TLS12_AESGCM_FIXED_IV_SIZE,
						      PTLS_TLS12_AESGCM_RECORD_IV_SIZE },
						    0 /* non_temporal */,
						    0 /* align_bits */,
						    sizeof (struct vpp_aead_context_t),
						    ptls_vpp_crypto_aead_aes128gcm_setup_crypto };

ptls_aead_algorithm_t ptls_vpp_crypto_aes256gcm = { "AES256-GCM",
						    PTLS_AESGCM_CONFIDENTIALITY_LIMIT,
						    PTLS_AESGCM_INTEGRITY_LIMIT,
						    &ptls_vpp_crypto_aes256ctr,
						    NULL,
						    PTLS_AES256_KEY_SIZE,
						    PTLS_AESGCM_IV_SIZE,
						    PTLS_AESGCM_TAG_SIZE,
						    { PTLS_TLS12_AESGCM_FIXED_IV_SIZE,
						      PTLS_TLS12_AESGCM_RECORD_IV_SIZE },
						    0 /* non_temporal */,
						    0 /* align_bits */,
						    sizeof (struct vpp_aead_context_t),
						    ptls_vpp_crypto_aead_aes256gcm_setup_crypto };

ptls_cipher_suite_t ptls_vpp_crypto_aes128gcmsha256 = { PTLS_CIPHER_SUITE_AES_128_GCM_SHA256,
							&ptls_vpp_crypto_aes128gcm,
							&ptls_openssl_sha256,
							PTLS_CIPHER_SUITE_NAME_AES_128_GCM_SHA256 };

ptls_cipher_suite_t ptls_vpp_crypto_aes256gcmsha384 = { PTLS_CIPHER_SUITE_AES_256_GCM_SHA384,
							&ptls_vpp_crypto_aes256gcm,
							&ptls_openssl_sha384,
							PTLS_CIPHER_SUITE_NAME_AES_256_GCM_SHA384 };

ptls_cipher_suite_t *ptls_vpp_crypto_cipher_suites[] = {
  &ptls_vpp_crypto_aes256gcmsha384, &ptls_vpp_crypto_aes128gcmsha256, NULL
};
