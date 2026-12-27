/* SPDX-License-Identifier: Apache-2.0 */
#include <mihomo_snell/snell.h>
#include <vnet/ip/ip4_inlines.h>
#include <vnet/udp/udp_inlines.h>
#include <endian.h>

enum
{
  RECORD_VERSION = 4,
  COMMAND_UDP = 6,
  FORWARD_UDP = 1,
  ADDRESS_IP4 = 4,
  TAG = 16,
  MAX_REQUEST = 0x3fff,
};

typedef CLIB_PACKED (struct {
  u8 version;
  u16 reserved;
  u16 padding;
  u16 payload;
}) record_header_t;

typedef struct
{
  u8 version;
  u8 command;
  u8 key_len;
} udp_hello_t;

typedef CLIB_PACKED (struct {
  u8 type;
  ip4_address_t ip;
  u16 port;
}) udp_endpoint_t;

typedef CLIB_PACKED (struct {
  u8 command;
  u8 domain_len;
  udp_endpoint_t target;
}) udp_request_t;

STATIC_ASSERT_SIZEOF (record_header_t, 7);
STATIC_ASSERT_SIZEOF (udp_hello_t, 3);
STATIC_ASSERT_SIZEOF (udp_endpoint_t, 7);
STATIC_ASSERT_SIZEOF (udp_request_t, 9);

/* Each packet consumes exactly two consecutive little-endian nonces.
   Both the even header and odd body nonce identify the same profile step. */
static inline u32
record_seq (const u8 nonce[12])
{
  u64 low;
  clib_memcpy_fast (&low, nonce, sizeof (low));
  return le64toh (low) >> 1;
}

static inline bool
advance_nonce (u8 nonce[12])
{
  for (u32 i = 0; i < 12; i++)
    if (++nonce[i])
      return true;
  return false;
}

static inline void
init_op (vnet_crypto_op_t *op, vnet_crypto_ctx_t *ctx, vnet_crypto_op_type_t type, u8 *nonce,
	 u8 *aad, u16 aad_len, u8 *dst, u16 len)
{
  vnet_crypto_op_init (ctx, op);
  op->type = type;
  op->iv = nonce;
  op->aad = aad;
  op->aad_len = aad_len;
  op->src = aad + aad_len;
  op->dst = dst;
  op->len = len;
  op->auth = op->src + len;
  op->auth_len = TAG;
}

static bool
decrypt (snell_flow_t *f, u8 *aad, u16 aad_len, u8 *dst, u16 len)
{
  vnet_crypto_op_t op;
  init_op (&op, f->rx_ctx, VNET_CRYPTO_OP_TYPE_DECRYPT, f->rx_nonce, aad, aad_len, dst, len);
  return vnet_crypto_process_ops (vlib_get_main (), &op, 0, 1) == 1 &&
	 op.status == VNET_CRYPTO_OP_STATUS_COMPLETED && advance_nonce (f->rx_nonce);
}

/* Reserve space for the complete record before consuming either nonce.
   A short FIFO leaves the original datagram in the Session pair. */
static int
send_record (mihomo_io_t *s, snell_flow_t *f, const snell_config_t *cfg, const u8 *src, u32 n)
{
  const snell_profile_t *p = &cfg->profile;
  bool hello = f->state == HELLO;
  u32 size = hello ? sizeof (udp_hello_t) + cfg->userkey_len : sizeof (udp_request_t) + n;
  u32 salt = hello ? p->salt_len : 0;
  u32 seq = record_seq (f->tx_nonce);
  u32 prefix = 0, pad = 0;
  if (p->interval)
    {
      prefix = snell_prefix (p, seq);
      pad = snell_padding (p, seq, size, prefix);
    }
  u32 total = salt + prefix + sizeof (record_header_t) + TAG + pad + size + TAG;
  svm_fifo_t *tx = s->tx_fifo;
  if (svm_fifo_max_enqueue_prod (tx) < total)
    {
      if (s->handle != SESSION_INVALID_HANDLE)
	svm_fifo_add_want_deq_ntf (tx, SVM_FIFO_WANT_DEQ_NOTIF);
      if (svm_fifo_max_enqueue_prod (tx) < total)
	{
	  snell_count (SNELL_BLOCKED);
	  return 0;
	}
    }
  svm_fifo_seg_t seg;
  if (svm_fifo_provision_chunks (tx, &seg, 1, total) != 1)
    return -1;
  u8 *out = seg.data;
  if (PREDICT_FALSE (seg.len < total))
    {
      /* GCM and profile interleaving require contiguous storage. */
      snell_worker_t *worker = &snell_main.workers[s->thread_index];
      vec_validate_aligned (worker->scratch, total - 1, CLIB_CACHE_LINE_BYTES);
      out = worker->scratch;
    }
  if (hello)
    {
      clib_memcpy_fast (out, p->salt_block, salt);
      for (u32 i = 0; i < 16; i++)
	out[p->pos[i]] = f->salt[i] ^ p->mask[i];
    }
  u8 *head = out + salt + prefix;
  u8 *padding = head + sizeof (record_header_t) + TAG;
  u8 *data = padding + pad;
  if (prefix)
    snell_fill (p, seq, out + salt, prefix);
  record_header_t *header = (record_header_t *) head;
  *header = (record_header_t){ .version = RECORD_VERSION,
			       .padding = clib_host_to_net_u16 (pad),
			       .payload = clib_host_to_net_u16 (size) };
  if (pad)
    snell_fill (p, seq, padding, pad);
  if (hello)
    {
      udp_hello_t *request = (udp_hello_t *) data;
      *request = (udp_hello_t){ .version = 1, .command = COMMAND_UDP, .key_len = cfg->userkey_len };
      clib_memcpy_fast (request + 1, cfg->userkey, cfg->userkey_len);
    }
  else
    {
      udp_request_t *request = (udp_request_t *) data;
      *request =
	(udp_request_t){ .command = FORWARD_UDP,
			 .target = { .type = ADDRESS_IP4, .ip = f->target, .port = f->dport } };
      clib_memcpy_fast (request + 1, src, n);
    }
  vnet_crypto_op_t ops[2];
  u8 header_nonce[12];
  clib_memcpy_fast (header_nonce, f->tx_nonce, sizeof (header_nonce));
  if (!advance_nonce (f->tx_nonce))
    return -1;
  init_op (&ops[0], f->tx_ctx, VNET_CRYPTO_OP_TYPE_ENCRYPT, header_nonce, out + salt, prefix, head,
	   sizeof (*header));
  init_op (&ops[1], f->tx_ctx, VNET_CRYPTO_OP_TYPE_ENCRYPT, f->tx_nonce, padding, pad, data, size);
  if (vnet_crypto_process_ops (vlib_get_main (), ops, 0, 2) != 2 ||
      ops[0].status != VNET_CRYPTO_OP_STATUS_COMPLETED ||
      ops[1].status != VNET_CRYPTO_OP_STATUS_COMPLETED || !advance_nonce (f->tx_nonce))
    {
      explicit_bzero (data, size);
      return -1;
    }
  if (pad)
    snell_mix (p, seq, padding, pad, size + TAG);
  if (out == seg.data)
    svm_fifo_enqueue_nocopy (tx, total);
  else
    {
      svm_fifo_seg_t record = { .data = out, .len = total };
      if (svm_fifo_enqueue_segments (tx, &record, 1, 0) != total)
	return -1;
    }
  if (s->handle != SESSION_INVALID_HANDLE && svm_fifo_set_event (tx) &&
      session_program_tx_io_evt (s->handle, SESSION_IO_EVT_TX))
    {
      svm_fifo_unset_event (tx);
      return -1;
    }
  return 1;
}

/* A mapped region remains owned by the consumer until consume_region.
   Split records drain incrementally, including bodies larger than the FIFO.
   A zero segment length means that the bytes have already been dequeued. */
static int
receive (mihomo_io_t *s, snell_flow_t *f, u32 need, svm_fifo_seg_t *region)
{
  svm_fifo_t *rx = s->rx_fifo;
  u32 available = svm_fifo_max_dequeue_cons (rx);
  if (!available)
    return 0;
  if (!f->partial && available >= need)
    {
      u32 segments = 1;
      if (svm_fifo_segments (rx, 0, region, &segments, need) == need)
	return 1;
    }
  u32 n = clib_min (need - f->received, available);
  vec_validate_aligned (f->buffer, need - 1, CLIB_CACHE_LINE_BYTES);
  if (svm_fifo_dequeue (rx, n, f->buffer + f->received) != n)
    return -1;
  f->received += n;
  f->partial = f->received < need;
  if (f->partial)
    return 0;
  f->received = 0;
  *region = (svm_fifo_seg_t){ .data = f->buffer };
  return 1;
}

static inline bool
consume_region (mihomo_io_t *s, const svm_fifo_seg_t *region)
{
  return !region->len || svm_fifo_dequeue_drop (s->rx_fifo, region->len) == region->len;
}

/* Place the seven-byte Snell endpoint in headroom so the UDP payload
   starts at the aligned buffer data address. Large replies use a chain. */
static int
receive_packet (snell_flow_t *f, u8 *body, vlib_frame_t **batch)
{
  vlib_main_t *vm = vlib_get_main ();
  u32 bi;
  vlib_buffer_t *b = 0;
  u8 *data = body + f->padding;
  bool fits = f->payload <= vlib_buffer_get_default_data_size (vm) + sizeof (udp_endpoint_t);
  if (f->payload >= sizeof (udp_endpoint_t) && vlib_buffer_alloc (vm, &bi, 1))
    {
      b = vlib_get_buffer (vm, bi);
      if (fits)
	data = vlib_buffer_push_uninit (b, sizeof (udp_endpoint_t));
    }
  if (!decrypt (f, body, f->padding, data, f->payload))
    {
      if (b)
	vlib_buffer_free_one (vm, bi);
      return -1;
    }
  const udp_endpoint_t *peer = (const udp_endpoint_t *) data;
  if (!b || peer->type != ADDRESS_IP4 || peer->ip.as_u32 != f->target.as_u32 ||
      peer->port != f->dport || f->payload - sizeof (*peer) > 65507)
    goto drop;
  u32 n = f->payload - sizeof (*peer);
  if (fits)
    {
      b->current_length = f->payload;
      vlib_buffer_advance (b, sizeof (*peer));
    }
  else
    {
      vlib_buffer_t *last = b;
      vlib_buffer_chain_init (b);
      if (vlib_buffer_chain_append_data_with_alloc (vm, b, &last, data + sizeof (*peer), n) != n)
	goto drop;
    }
  b->flags |= VNET_BUFFER_F_LOCALLY_ORIGINATED;
  vnet_buffer (b)->sw_if_index[VLIB_RX] = 0;
  vnet_buffer (b)->sw_if_index[VLIB_TX] = 0;
  vlib_buffer_push_udp (b, f->dport, f->sport);
  /* DF lets the normal IPv4 rewrite enforce the current route MTU. */
  vlib_buffer_push_ip4 (vm, b, &f->target, &f->client, IP_PROTOCOL_UDP, 0);
  if (!*batch)
    *batch = vlib_get_frame_to_node (vm, snell_main.ip4_lookup);
  u32 *buffers = vlib_frame_vector_args (*batch);
  buffers[(*batch)->n_vectors++] = bi;
  return 1;
drop:
  if (b)
    vlib_buffer_free_one (vm, bi);
  snell_count (SNELL_DROPPED);
  return 1;
}

static int
read_record (mihomo_io_t *s, snell_flow_t *f, const snell_profile_t *p, vlib_frame_t **batch)
{
  svm_fifo_seg_t region;
  u32 seq = record_seq (f->rx_nonce);
  if (!f->payload)
    {
      u32 prefix = p->prefix_max ? snell_prefix (p, seq) : 0;
      record_header_t header;
      int rv = receive (s, f, prefix + sizeof (header) + TAG, &region);
      if (rv <= 0)
	return rv;
      if (!decrypt (f, region.data, prefix, (u8 *) &header, sizeof (header)) ||
	  header.version != RECORD_VERSION || !consume_region (s, &region))
	return -1;
      f->padding = clib_net_to_host_u16 (header.padding);
      f->payload = clib_net_to_host_u16 (header.payload);
      if (!f->payload || (!p->interval && (header.reserved || f->padding)))
	return -1;
    }
  int rv = receive (s, f, f->padding + f->payload + TAG, &region);
  if (rv <= 0)
    return rv;
  if (f->padding)
    snell_mix (p, seq, region.data, f->padding, f->payload + TAG);
  if (f->state == REPLY)
    {
      u8 reply;
      if (f->payload != 1 || !decrypt (f, region.data, f->padding, &reply, 1) || reply)
	return -1;
      f->state = READY;
      snell_count (SNELL_READY);
    }
  else if (receive_packet (f, region.data, batch) < 0)
    return -1;
  f->payload = 0;
  return consume_region (s, &region) ? 1 : -1;
}

static int
handshake (mihomo_io_t *s, u32 pair_index, const snell_config_t *cfg)
{
  snell_flow_t *f = &snell_main.flows[pair_index];
  int rv;
  if (f->state == TX_KEY)
    {
      rv = snell_derive_key (pair_index);
      if (rv <= 0)
	return rv;
      f->state = HELLO;
    }
  if (f->state == HELLO)
    {
      rv = send_record (s, f, cfg, 0, 0);
      if (rv <= 0)
	return rv;
      f->state = SALT;
    }
  if (f->state == SALT)
    {
      const snell_profile_t *p = &cfg->profile;
      svm_fifo_seg_t region;
      rv = receive (s, f, p->salt_len, &region);
      if (rv <= 0)
	return rv;
      for (u32 i = 0; i < 16; i++)
	f->salt[i] = p->mask[i] ^ region.data[p->pos[i]];
      if (!consume_region (s, &region))
	return -1;
      f->state = RX_KEY;
    }
  if (f->state == RX_KEY)
    {
      rv = snell_derive_key (pair_index);
      if (rv <= 0)
	return rv;
      f->state = REPLY;
    }
  return 1;
}

int
snell_tunnel (u32 id, mihomo_io_t *s, const u8 *payload, u32 size, bool *activity)
{
  snell_flow_t *f = &snell_main.flows[id];
  const snell_config_t *cfg = pool_elt_at_index (snell_main.configs, f->config_index);
  svm_fifo_t *rx = s->rx_fifo;
  svm_fifo_unset_event (rx);
  /* Only the consumer moves head. New arrivals can change occupancy. */
  u32 head = rx->shr->head;
  int status = 1;
  if (f->state < REPLY)
    status = handshake (s, id, cfg);
  vlib_frame_t *batch = 0;
  if (status > 0)
    for (u32 i = 0; i < 32 && svm_fifo_max_dequeue_cons (rx); i++)
      {
	status = read_record (s, f, &cfg->profile, &batch);
	if (status <= 0)
	  break;
	*activity = true;
      }
  /* Publish earlier authenticated packets even if a later record failed. */
  if (batch)
    {
      vlib_increment_simple_counter (&snell_main.counters[SNELL_RX], s->thread_index, 0,
				     batch->n_vectors);
      vlib_put_frame_to_node (vlib_get_main (), snell_main.ip4_lookup, batch);
    }
  if (status < 0)
    goto fail;
  u32 consumed = rx->shr->head - head;
  if (s->handle != SESSION_INVALID_HANDLE && consumed && svm_fifo_needs_deq_ntf (rx, consumed))
    {
      svm_fifo_clear_deq_ntf (rx);
      if (session_program_transport_io_evt (s->handle, SESSION_IO_EVT_RX))
	goto fail;
    }
  if (f->state != READY)
    return 0;
  if (svm_fifo_max_dequeue_cons (rx))
    snell_main.wake_pair (s->thread_index, id);
  if (!payload)
    return 0;
  if (size > MAX_REQUEST - sizeof (udp_request_t))
    {
      snell_count (SNELL_DROPPED);
      return MIHOMO_DGRAM_DROPPED;
    }
  int rv = send_record (s, f, cfg, payload, size);
  if (rv < 0)
    goto fail;
  if (rv)
    snell_count (SNELL_TX);
  return rv;
fail:
  snell_count (SNELL_ERRORS);
  return -1;
}
