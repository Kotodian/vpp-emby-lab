/* SPDX-License-Identifier: Apache-2.0 */
#include <mihomo_ss/ss.h>
#include <sys/random.h>
#include <time.h>

enum
{
  TAG = 16,
  MAX_TX = 16384,
  MAX_PADDING = 900,
  MAX_HEADER = 32 + 7 * 16 + 11 + TAG + 2 + 255 + 4 + MAX_PADDING + TAG,
};

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u8 *buffer;
  u32 config, received;
  u16 length, offset;
  bool sent, response, buffered;
  u8 tx_nonce[12], rx_nonce[12];
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline1);
  u8 salt[32];
  ip4_address_t target;
  u16 port;
} ss_flow_t;

STATIC_ASSERT_OFFSET_OF (ss_flow_t, cacheline1, CLIB_CACHE_LINE_BYTES);
STATIC_ASSERT_SIZEOF (ss_flow_t, 2 * CLIB_CACHE_LINE_BYTES);

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u8 scratch[MAX_TX + MAX_HEADER];
} ss_worker_t;

static ss_flow_t *flows;
static ss_worker_t *workers;
enum
{
  OPENED,
  CLOSED,
  ERRORS,
  TX_BYTES,
  RX_BYTES,
  BLOCKED
};
static vlib_simple_counter_main_t counters[] = {
  [OPENED] = { .stat_segment_name = "/mihomo/ss/tcp/opened" },
  [CLOSED] = { .stat_segment_name = "/mihomo/ss/tcp/closed" },
  [ERRORS] = { .stat_segment_name = "/mihomo/ss/tcp/errors" },
  [TX_BYTES] = { .stat_segment_name = "/mihomo/ss/tcp/tx-bytes" },
  [RX_BYTES] = { .stat_segment_name = "/mihomo/ss/tcp/rx-bytes" },
  [BLOCKED] = { .stat_segment_name = "/mihomo/ss/tcp/blocked" },
};

static_always_inline void
count (u32 metric, u32 value)
{
  vlib_increment_simple_counter (&counters[metric], vlib_get_thread_index (), 0, value);
}

void
ss_tcp_init (u32 n)
{
  vec_validate_aligned (flows, n - 1, CLIB_CACHE_LINE_BYTES);
  vec_validate_aligned (workers, vlib_get_n_threads () - 1, CLIB_CACHE_LINE_BYTES);
  for (u32 i = 0; i < n; i++)
    flows[i].config = ~0u;
  for (u32 i = 0; i < ARRAY_LEN (counters); i++)
    vlib_validate_simple_counter (&counters[i], 0);
}

static void
prepare (u32 config, u32 id, session_endpoint_cfg_t *ep, const ip4_address_t *target, u16 port)
{
  const ss_config_t *cfg = ss_config (config);
  ss_flow_t *f = &flows[id];
  f->config = config;
  f->target = *target;
  f->port = port;
  ep->ip.ip4 = cfg->server;
  ep->port = cfg->port;
  count (OPENED, 1);
}

static void
release (u32 id)
{
  ss_flow_t *f = &flows[id];
  if (f->config == ~0u)
    return;
  u8 cipher = ss_config (f->config)->cipher;
  vnet_crypto_ctx_set_cipher_key (ss_ctx (id, cipher, true), 0, 0);
  vnet_crypto_ctx_set_cipher_key (ss_ctx (id, cipher, false), 0, 0);
  if (f->buffer)
    {
      explicit_bzero (f->buffer, vec_len (f->buffer));
      vec_free (f->buffer);
    }
  *f = (ss_flow_t){ .config = ~0u };
  count (CLOSED, 1);
}

static_always_inline bool
advance (u8 *nonce)
{
  for (u32 i = 0; i < 12; i++)
    if (++nonce[i])
      return true;
  return false;
}

static_always_inline void
put16 (u8 *p, u16 value)
{
  value = clib_host_to_net_u16 (value);
  clib_memcpy_fast (p, &value, 2);
}

/* Write both authenticated chunks together. Reserve FIFO space before advancing
   the nonce, including for a server-first connection with only padding. */
static int
write_stream (u32 id, mihomo_io_t *s, const u8 *src, u32 size)
{
  ss_flow_t *f = &flows[id];
  if (size > MAX_TX)
    goto fail;
  if (!size && f->sent)
    return 0;
  const ss_config_t *cfg = ss_config (f->config);
  vnet_crypto_ctx_t *ctx = ss_ctx (id, cfg->cipher, true);
  u32 prefix = 0, fixed = 2, address = 0, pad = 0, domain_len = 0;
  const char *domain = 0;
  if (!f->sent)
    {
      if (ss_main.target_domain)
	domain = ss_main.target_domain (id);
      if (domain)
	{
	  domain_len = strnlen (domain, 256);
	  if (!domain_len || domain_len > 255)
	    goto fail;
	}
      prefix = cfg->key_len + 16 * (cfg->key_count - 1);
      fixed = 11;
      address = domain ? domain_len + 6 : 9;
      if (size < MAX_PADDING)
	{
	  u16 random;
	  if (getrandom (&random, sizeof (random), GRND_NONBLOCK) != sizeof (random))
	    goto fail;
	  pad = 1 + random % MAX_PADDING;
	}
    }
  u32 total = prefix + fixed + TAG * 2 + address + pad + size;
  svm_fifo_t *tx = s->tx_fifo;
  if (svm_fifo_max_enqueue_prod (tx) < total)
    {
      if (s->handle != SESSION_INVALID_HANDLE)
	svm_fifo_add_want_deq_ntf (tx, SVM_FIFO_WANT_DEQ_NOTIF);
      if (svm_fifo_max_enqueue_prod (tx) < total)
	{
	  count (BLOCKED, 1);
	  return 0;
	}
    }
  svm_fifo_seg_t seg;
  if (svm_fifo_provision_chunks (tx, &seg, 1, total) != 1)
    goto fail;
  u8 *out = seg.len >= total ? seg.data : workers[s->thread_index].scratch;
  u8 *header = out + prefix;
  u8 *body = header + fixed + TAG;
  if (!f->sent)
    {
      if (getrandom (f->salt, cfg->key_len, GRND_NONBLOCK) != cfg->key_len ||
	  !ss_set_session_key (ctx, cfg, f->salt, cfg->key_len) ||
	  !ss_identities (cfg, f->salt, out + cfg->key_len))
	goto fail;
      clib_memcpy_fast (out, f->salt, cfg->key_len);
      header[0] = 0;
      u64 timestamp = clib_host_to_net_u64 (time (0));
      clib_memcpy_fast (header + 1, &timestamp, 8);
      if (domain)
	{
	  body[0] = 3;
	  body[1] = domain_len;
	  clib_memcpy_fast (body + 2, domain, domain_len);
	}
      else
	{
	  body[0] = 1;
	  clib_memcpy_fast (body + 1, &f->target, 4);
	}
      clib_memcpy_fast (body + address - 4, &f->port, 2);
      put16 (body + address - 2, pad);
      clib_memset (body + address, 0, pad);
      if (size)
	clib_memcpy_fast (body + address + pad, src, size);
      src = body;
    }
  u32 length = address + pad + size;
  put16 (header + fixed - 2, length);
  vnet_crypto_op_t ops[2];
  u8 header_nonce[12];
  clib_memcpy_fast (header_nonce, f->tx_nonce, sizeof (header_nonce));
  if (!advance (f->tx_nonce))
    goto fail;
  ss_op_init (&ops[0], ctx, true, header_nonce, header, header, fixed, header + fixed);
  ss_op_init (&ops[1], ctx, true, f->tx_nonce, (u8 *) src, body, length, body + length);
  if (vnet_crypto_process_ops (vlib_get_main (), ops, 0, 2) != 2 ||
      ops[0].status != VNET_CRYPTO_OP_STATUS_COMPLETED ||
      ops[1].status != VNET_CRYPTO_OP_STATUS_COMPLETED || !advance (f->tx_nonce))
    goto fail;
  if (out == seg.data)
    svm_fifo_enqueue_nocopy (tx, total);
  else if (svm_fifo_enqueue (tx, total, out) != total)
    goto fail;
  if (s->handle != SESSION_INVALID_HANDLE && svm_fifo_set_event (tx) &&
      session_program_tx_io_evt (s->handle, SESSION_IO_EVT_TX))
    {
      svm_fifo_unset_event (tx);
      goto fail;
    }
  f->sent = true;
  count (TX_BYTES, size);
  return size;
fail:
  count (ERRORS, 1);
  return -1;
}

/* The response header includes the request salt. This binds it to this
   particular TCP connection before any application data can be published. */
static int
read_header (ss_flow_t *f, const ss_config_t *cfg, vnet_crypto_ctx_t *ctx, svm_fifo_t *rx, bool eof)
{
  u8 data[32 + 11 + 32 + TAG];
  u32 salt = f->response ? 0 : cfg->key_len;
  u32 fixed = f->response ? 2 : 11 + salt;
  u32 need = salt + fixed + TAG;
  u32 available = svm_fifo_max_dequeue_cons (rx);
  if (available < need)
    return eof && (available || !f->response) ? -1 : 0;
  if (!f->sent || svm_fifo_dequeue (rx, need, data) != need)
    return -1;
  u8 *header = data + salt;
  if (salt && (!memcmp (data, f->salt, salt) || !ss_set_session_key (ctx, cfg, data, cfg->key_len)))
    return -1;
  if (!ss_aead (ctx, false, f->rx_nonce, header, header, fixed) || !advance (f->rx_nonce))
    return -1;
  if (salt)
    {
      u64 timestamp;
      clib_memcpy_fast (&timestamp, header + 1, 8);
      timestamp = clib_net_to_host_u64 (timestamp);
      u64 now = time (0);
      if (header[0] != 1 || timestamp < now - 30 || timestamp > now + 30 ||
	  memcmp (header + 9, f->salt, salt))
	return -1;
      f->response = true;
    }
  clib_memcpy_fast (&f->length, header + fixed - 2, 2);
  f->length = clib_net_to_host_u16 (f->length);
  return f->length ? 1 : -1;
}

static int
read_stream (u32 id, mihomo_io_t *s, u8 *dst, u32 size, bool eof)
{
  ss_flow_t *f = &flows[id];
  const ss_config_t *cfg = ss_config (f->config);
  vnet_crypto_ctx_t *ctx = ss_ctx (id, cfg->cipher, false);
  svm_fifo_t *rx = s->rx_fifo;
  svm_fifo_unset_event (rx);
  u32 head = rx->shr->head;
  int rv = 0;
  if (!f->length)
    {
      rv = read_header (f, cfg, ctx, rx, eof);
      if (rv <= 0)
	goto done;
    }
  if (!f->buffered)
    {
      u32 need = f->length + TAG;
      u32 available = svm_fifo_max_dequeue_cons (rx);
      if (eof && available < need - f->received)
	goto fail;
      svm_fifo_seg_t seg;
      u32 segments = 1;
      if (!f->received && available >= need && f->length <= size &&
	  svm_fifo_segments (rx, 0, &seg, &segments, need) == need)
	{
	  if (!ss_aead (ctx, false, f->rx_nonce, seg.data, dst, f->length) ||
	      !advance (f->rx_nonce) || svm_fifo_dequeue_drop (rx, need) != need)
	    goto fail;
	  rv = f->length;
	  f->length = 0;
	  goto done;
	}
      /* A record can exceed both the Session FIFO and the pair block. */
      u32 take = clib_min (available, need - f->received);
      if (take)
	{
	  vec_validate_aligned (f->buffer, need - 1, CLIB_CACHE_LINE_BYTES);
	  if (svm_fifo_dequeue (rx, take, f->buffer + f->received) != take)
	    goto fail;
	  f->received += take;
	}
      if (f->received < need)
	{
	  rv = 0;
	  goto done;
	}
      if (!ss_aead (ctx, false, f->rx_nonce, f->buffer, f->buffer, f->length) ||
	  !advance (f->rx_nonce))
	goto fail;
      f->received = 0;
      f->buffered = true;
    }
  rv = clib_min (size, f->length - f->offset);
  clib_memcpy_fast (dst, f->buffer + f->offset, rv);
  f->offset += rv;
  if (f->offset == f->length)
    {
      f->offset = f->length = 0;
      f->buffered = false;
    }
done:
  if (rv < 0)
    goto fail;
  u32 consumed = rx->shr->head - head;
  if (s->handle != SESSION_INVALID_HANDLE && consumed && svm_fifo_needs_deq_ntf (rx, consumed))
    {
      svm_fifo_clear_deq_ntf (rx);
      if (session_program_transport_io_evt (s->handle, SESSION_IO_EVT_RX))
	goto fail;
    }
  if (rv)
    count (RX_BYTES, rv);
  return rv;
fail:
  count (ERRORS, 1);
  return -1;
}

const mihomo_tcp_vft_t ss_tcp = {
  .prepare = prepare,
  .read = read_stream,
  .write = write_stream,
  .release = release,
};
