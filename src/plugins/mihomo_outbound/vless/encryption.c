/* SPDX-License-Identifier: Apache-2.0 */
#include <vnet/vnet.h>
#include <mihomo_outbound/vless/encryption.h>

#ifdef VLESS_ENCRYPTION
#include <oqs/oqs.h>
#endif

#if defined(OQS_ENABLE_KEM_ml_kem_768) && defined(VLESS_ENCRYPTION)
#include <blake3.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <vnet/crypto/crypto.h>
#include <mihomo_outbound/vless/xhttp/internal.h>

enum
{
  TAG = 16,
  HEADER = 5,
  MAX_RECORD = 16640,
  RELAY = 16 + 1088,
  PUBLIC = 1184 + 32,
  SERVER_KEY = 1088 + 32,
  SERVER_HELLO = SERVER_KEY + TAG + 32 + 18,
};

typedef struct
{
  vnet_crypto_ctx_t *ctx;
  u8 nonce[12];
} direction_t;

typedef enum
{
  WAIT_HELLO,
  WAIT_PADDING,
  WAIT_RANDOM,
  RECORDS,
} phase_t;

struct vless_crypto
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline);
  direction_t tx, rx;
  vless_ticket_t *cache;
  phase_t phase;
  u32 received, offset, available, padding_len;
  u8 *large_padding;
  u8 key[96]; /* ephemeral KEM || X25519 || relay secret */
  u8 ticket[16];
  bool resumed;
  union
  {
    struct
    {
      u8 secret[2400], public[PUBLIC], scalar[32];
    } handshake;
    u8 record[HEADER + MAX_RECORD];
  };
};

STATIC_ASSERT (OQS_KEM_ml_kem_768_length_public_key == 1184, "ML-KEM public key size");
STATIC_ASSERT (OQS_KEM_ml_kem_768_length_secret_key == 2400, "ML-KEM secret key size");

/* XHTTP owns a fixed number of streams per worker. Reserve their key
 * contexts once on main, before publishing the first encrypted outbound. */
typedef struct
{
  vnet_crypto_ctx_t *tx, *rx;
} crypto_slot_t;

static crypto_slot_t *slots;

int
vless_crypto_validate (const u8 *public_key)
{
  u8 ciphertext[1088], secret[32];
  if (!slots)
    OQS_init ();
  OQS_STATUS status = OQS_KEM_ml_kem_768_encaps (ciphertext, secret, public_key);
  explicit_bzero (secret, sizeof (secret));
  if (status != OQS_SUCCESS)
    return VNET_API_ERROR_INVALID_VALUE;
  if (slots)
    return 0;

  vnet_crypto_ctx_t *ctx = vnet_crypto_ctx_create (VNET_CRYPTO_ALG_AES_256_GCM);
  if (!ctx->handlers[VNET_CRYPTO_OP_TYPE_ENCRYPT][VNET_CRYPTO_HANDLER_TYPE_SIMPLE] ||
      !ctx->handlers[VNET_CRYPTO_OP_TYPE_DECRYPT][VNET_CRYPTO_HANDLER_TYPE_SIMPLE])
    {
      vnet_crypto_ctx_destroy (vlib_get_main (), ctx);
      return VNET_API_ERROR_UNSUPPORTED;
    }
  vec_validate_aligned (slots, XH_FLOWS * vlib_get_n_threads () - 1, CLIB_CACHE_LINE_BYTES);
  crypto_slot_t *slot;
  vec_foreach (slot, slots)
    {
      slot->tx = slot == slots ? ctx : vnet_crypto_ctx_create (VNET_CRYPTO_ALG_AES_256_GCM);
      slot->rx = vnet_crypto_ctx_create (VNET_CRYPTO_ALG_AES_256_GCM);
    }
  return 0;
}

static bool
derive (direction_t *d, const u8 *context, u32 len, const u8 *secret, u32 size)
{
  blake3_hasher h;
  u8 key[32];
  blake3_hasher_init_derive_key_raw (&h, context, len);
  blake3_hasher_update (&h, secret, size);
  blake3_hasher_finalize (&h, key, sizeof (key));
  bool ok = vnet_crypto_ctx_set_cipher_key (d->ctx, key, sizeof (key));
  explicit_bzero (&h, sizeof (h));
  explicit_bzero (key, sizeof (key));
  clib_memset (d->nonce, 0, sizeof (d->nonce));
  return ok;
}

/* Tags immediately follow the payload. The handshake has no associated
 * data. Each application record authenticates its five-byte header. */
static bool
process_aead (direction_t *d, bool seal, u8 *data, u32 size, u8 *header)
{
  vnet_crypto_op_t op;
  vnet_crypto_op_init (d->ctx, &op);
  op.type = seal ? VNET_CRYPTO_OP_TYPE_ENCRYPT : VNET_CRYPTO_OP_TYPE_DECRYPT;
  op.iv = d->nonce;
  op.src = op.dst = data;
  op.len = size;
  op.aad = header;
  op.aad_len = header ? HEADER : 0;
  op.auth = data + size;
  op.auth_len = TAG;
  return vnet_crypto_process_ops (vlib_get_main (), &op, 0, 1) == 1 &&
	 op.status == VNET_CRYPTO_OP_STATUS_COMPLETED;
}

static bool
aead (direction_t *d, bool seal, u8 *data, u32 size, u8 *header)
{
  for (int i = sizeof (d->nonce) - 1; i >= 0; i--)
    if (++d->nonce[i])
      return process_aead (d, seal, data, size, header);
  return false;
}

static bool
x25519 (vless_crypto_t *c, const u8 *peer)
{
  u8 *scalar = c->handshake.scalar;
  if (!peer && RAND_priv_bytes (scalar, 32) != 1)
    return false;
  EVP_PKEY *key = EVP_PKEY_new_raw_private_key (EVP_PKEY_X25519, NULL, scalar, 32);
  if (!key)
    return false;
  size_t len = 32;
  bool ok;
  if (!peer)
    ok = EVP_PKEY_get_raw_public_key (key, c->handshake.public + 1184, &len) == 1;
  else
    {
      EVP_PKEY *remote = EVP_PKEY_new_raw_public_key (EVP_PKEY_X25519, NULL, peer, 32);
      EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new (key, NULL);
      ok = remote && ctx && EVP_PKEY_derive_init (ctx) == 1 &&
	   EVP_PKEY_derive_set_peer (ctx, remote) == 1 &&
	   EVP_PKEY_derive (ctx, c->key + 32, &len) == 1;
      EVP_PKEY_CTX_free (ctx);
      EVP_PKEY_free (remote);
    }
  EVP_PKEY_free (key);
  return ok && len == 32;
}

static bool
seal_length (direction_t *d, u8 *dst, u16 len)
{
  dst[0] = len >> 8;
  dst[1] = len;
  return aead (d, true, dst, 2, 0);
}

static bool
hello (vless_crypto_t *c, u64 handle, const u8 *public_key)
{
  /* A fresh XHTTP stream has an empty POST. Keep both hello variants
   * atomic and leave room for the first request in the resumed case. */
  u8 wire[RELAY + 18 + PUBLIC + TAG + 1111];
  u8 *exchange = wire + RELAY;
  if (RAND_bytes (wire, 16) != 1 ||
      OQS_KEM_ml_kem_768_encaps (wire + 16, c->key + 64, public_key) != OQS_SUCCESS ||
      !derive (&c->tx, wire, 16, c->key + 64, 32))
    return false;
  if (c->cache && c->cache->expires > (u64) time (NULL))
    {
      c->resumed = true;
      c->phase = WAIT_RANDOM;
      clib_memcpy_fast (c->key, c->cache->pfs, 64);
      clib_memcpy_fast (c->ticket, c->cache->ticket, 16);
      clib_memcpy_fast (exchange + 18, c->ticket, 16);
      if (!seal_length (&c->tx, exchange, 32) || !aead (&c->tx, true, exchange + 18, 16, 0) ||
	  !derive (&c->tx, exchange + 18, 32, c->key, sizeof (c->key)))
	return false;
      return xh_write_packet (handle, wire, RELAY + 18 + 32, 0, 0) == 1;
    }

  c->phase = WAIT_HELLO;
  if (OQS_KEM_ml_kem_768_keypair (c->handshake.public, c->handshake.secret) != OQS_SUCCESS ||
      !x25519 (c, 0))
    return false;
  clib_memcpy_fast (exchange + 18, c->handshake.public, PUBLIC);
  u8 *padding = exchange + 18 + PUBLIC + TAG;
  /* Xray's first padding span includes the sealed length and tag. */
  u16 random_size;
  if (RAND_bytes ((u8 *) &random_size, sizeof (random_size)) != 1)
    return false;
  u32 size = 111 + ((u32) random_size * 1000 >> 16) - 18 - TAG;
  clib_memset (padding + 18, 0, size);
  if (!seal_length (&c->tx, exchange, PUBLIC + TAG) ||
      !aead (&c->tx, true, exchange + 18, PUBLIC, 0) ||
      !seal_length (&c->tx, padding, size + TAG) || !aead (&c->tx, true, padding + 18, size, 0))
    return false;
  return xh_write_packet (handle, wire, padding - wire + 18 + size + TAG, 0, 0) == 1;
}

vless_crypto_t *
vless_crypto_open (u64 handle, const u8 *public_key, vless_ticket_t *ticket)
{
  xh_flow_t *flow = xh_lookup (handle);
  if (!flow || !slots)
    return 0;
  u32 index = flow - xh_worker ()->flows;
  crypto_slot_t *slot = &slots[vlib_get_thread_index () * XH_FLOWS + index];
  /* Only live connections need the handshake and record workspace. Every
     record is filled before use, including after a partial read. */
  vless_crypto_t *c = clib_mem_alloc_aligned_or_null (sizeof (*c), CLIB_CACHE_LINE_BYTES);
  if (!c)
    return 0;
  clib_memset (c, 0, STRUCT_OFFSET_OF (vless_crypto_t, record));
  c->tx.ctx = slot->tx;
  c->rx.ctx = slot->rx;
  c->cache = ticket;
  if (!hello (c, handle, public_key))
    {
      vless_crypto_close (c);
      return 0;
    }
  return c;
}

static int
fill (vless_crypto_t *c, u64 handle, u8 *dst, u32 size)
{
  int n = mihomo_xhttp_read (handle, dst + c->received, size - c->received);
  if (n <= 0)
    return n;
  c->received += n;
  return c->received == size;
}

static bool
server_hello (vless_crypto_t *c, u8 *reply)
{
  /* The server key uses the reserved all-ones nonce of the relay key. */
  clib_memset (c->tx.nonce, 0xff, sizeof (c->tx.nonce));
  if (!process_aead (&c->tx, false, reply, SERVER_KEY, 0) ||
      OQS_KEM_ml_kem_768_decaps (c->key, reply, c->handshake.secret) != OQS_SUCCESS ||
      !x25519 (c, reply + 1088) ||
      !derive (&c->tx, c->handshake.public, PUBLIC, c->key, sizeof (c->key)) ||
      !derive (&c->rx, reply, SERVER_KEY, c->key, sizeof (c->key)))
    return false;
  explicit_bzero (&c->handshake, sizeof (c->handshake));
  u8 *ticket = reply + SERVER_KEY + TAG;
  u8 *length = ticket + 32;
  if (!aead (&c->rx, false, ticket, 16, 0) || !aead (&c->rx, false, length, 2, 0))
    return false;
  clib_memcpy_fast (c->ticket, ticket, 16);
  c->padding_len = (length[0] << 8) | length[1];
  return c->padding_len > TAG;
}

int
vless_crypto_handshake (vless_crypto_t *c, u64 handle)
{
  if (c->phase == WAIT_HELLO)
    {
      /* The reply arrives in fragments while the ephemeral secret is live. */
      u8 *hello = c->record + sizeof (c->handshake);
      int rv = fill (c, handle, hello, SERVER_HELLO);
      if (rv <= 0)
	return rv;
      if (!server_hello (c, hello))
	return -1;
      c->received = 0;
      c->phase = WAIT_PADDING;
      if (c->padding_len > sizeof (c->record))
	c->large_padding = clib_mem_alloc (c->padding_len);
    }
  if (c->phase == WAIT_PADDING)
    {
      u8 *padding = c->large_padding ? c->large_padding : c->record;
      int rv = fill (c, handle, padding, c->padding_len);
      if (rv <= 0)
	return rv;
      if (!aead (&c->rx, false, padding, c->padding_len - TAG, 0))
	return -1;
      if (c->large_padding)
	{
	  clib_mem_free (c->large_padding);
	  c->large_padding = 0;
	}
      u16 seconds = (c->ticket[0] << 8) | c->ticket[1];
      if (c->cache && seconds)
	{
	  clib_memcpy_fast (c->cache->ticket, c->ticket, 16);
	  clib_memcpy_fast (c->cache->pfs, c->key, 64);
	  c->cache->expires = time (NULL) + seconds;
	}
      explicit_bzero (c->key, sizeof (c->key));
      c->received = 0;
      c->phase = RECORDS;
    }
  return 1;
}

static int
write_record (vless_crypto_t *c, u64 handle, const u8 *header, u32 hlen, const u8 *data, u32 size)
{
  u8 *wire;
  u32 len = hlen + size + TAG;
  int rv = xh_reserve (handle, HEADER + len, true, &wire);
  if (rv <= 0)
    return rv;
  wire[0] = 23;
  wire[1] = wire[2] = 3;
  wire[3] = len >> 8;
  wire[4] = len;
  if (hlen)
    clib_memcpy_fast (wire + HEADER, header, hlen);
  clib_memcpy_fast (wire + HEADER + hlen, data, size);
  if (!aead (&c->tx, true, wire + HEADER, hlen + size, wire))
    {
      explicit_bzero (wire, HEADER + len);
      xh_lookup (handle)->failed = true;
      return -1;
    }
  return 1;
}

int
vless_crypto_write (vless_crypto_t *c, u64 handle, const u8 *data, u32 size)
{
  u32 done = 0;
  while (done < size)
    {
      u32 n = clib_min (size - done, 8192);
      int rv = write_record (c, handle, 0, 0, data + done, n);
      if (rv <= 0)
	return rv < 0 ? rv : (int) done;
      done += n;
    }
  return done;
}

int
vless_crypto_packet (vless_crypto_t *c, u64 handle, const u8 *header, u32 hlen, const u8 *data,
		     u32 size)
{
  if (hlen > MAX_RECORD - TAG || size > MAX_RECORD - TAG - hlen)
    return -1;
  return write_record (c, handle, header, hlen, data, size);
}

static int
read_record (vless_crypto_t *c, u64 handle)
{
  u8 *wire = c->record;
  if (c->phase == WAIT_RANDOM)
    {
      int rv = fill (c, handle, wire, 16);
      if (rv <= 0)
	return rv;
      if (!derive (&c->rx, wire, 16, c->key, sizeof (c->key)))
	return -1;
      explicit_bzero (c->key, sizeof (c->key));
      c->phase = RECORDS;
      c->received = 0;
    }
  if (c->received < HEADER)
    {
      int rv = fill (c, handle, wire, HEADER);
      if (rv <= 0)
	return rv;
    }
  u32 len = (wire[3] << 8) | wire[4];
  if (wire[0] != 23 || wire[1] != 3 || wire[2] != 3 || len <= TAG || len > MAX_RECORD)
    return -1;
  int rv = fill (c, handle, wire, HEADER + len);
  if (rv <= 0)
    return rv;
  if (!aead (&c->rx, false, wire + HEADER, len - TAG, wire))
    return -1;
  c->resumed = false;
  c->received = 0;
  c->offset = HEADER;
  c->available = len - TAG;
  return 1;
}

int
vless_crypto_read (vless_crypto_t *c, u64 handle, u8 *dst, u32 size)
{
  xh_flow_t *f = xh_lookup (handle);
  if (!f)
    return -1;
  u32 done = 0;
  while (done < size)
    {
      if (!c->available)
	{
	  int rv = read_record (c, handle);
	  if (rv < 0)
	    return -1;
	  if (!rv)
	    break;
	}
      u32 n = clib_min (size - done, c->available);
      clib_memcpy_fast (dst + done, c->record + c->offset, n);
      c->offset += n;
      c->available -= n;
      done += n;
    }
  if (f->buffered && !c->available && f->get.eof)
    xh_arm (f, 1);
  f->buffered = c->available != 0;
  return done;
}

bool
vless_crypto_complete (vless_crypto_t *c)
{
  return c->phase == RECORDS && !c->received && !c->available && !c->resumed;
}

void
vless_crypto_close (vless_crypto_t *c)
{
  /* A rejected ticket forces a fresh handshake on the next connection.
   * Never replay early application data or invalidate a newer ticket. */
  if (c->resumed && c->cache && !memcmp (c->cache->ticket, c->ticket, 16))
    explicit_bzero (c->cache, sizeof (*c->cache));
  if (c->large_padding)
    clib_mem_free (c->large_padding);
  vnet_crypto_ctx_set_cipher_key (c->tx.ctx, 0, 0);
  vnet_crypto_ctx_set_cipher_key (c->rx.ctx, 0, 0);
  explicit_bzero (c, sizeof (*c));
  clib_mem_free (c);
}

#else

int
vless_crypto_validate (const u8 *public_key)
{
  return VNET_API_ERROR_UNSUPPORTED;
}

vless_crypto_t *
vless_crypto_open (u64 handle, const u8 *public_key, vless_ticket_t *ticket)
{
  return 0;
}

int
vless_crypto_handshake (vless_crypto_t *c, u64 handle)
{
  return -1;
}

int
vless_crypto_read (vless_crypto_t *c, u64 handle, u8 *dst, u32 size)
{
  return -1;
}

int
vless_crypto_write (vless_crypto_t *c, u64 handle, const u8 *data, u32 size)
{
  return -1;
}

int
vless_crypto_packet (vless_crypto_t *c, u64 handle, const u8 *header, u32 hlen, const u8 *data,
		     u32 size)
{
  return -1;
}

bool
vless_crypto_complete (vless_crypto_t *c)
{
  return false;
}

void
vless_crypto_close (vless_crypto_t *c)
{
}

#endif
