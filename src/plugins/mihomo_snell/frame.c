/* SPDX-License-Identifier: Apache-2.0 */
#include <mihomo_snell/snell.h>
#include <vnet/ip/ip4_inlines.h>
#include <vnet/udp/udp_inlines.h>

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

static bool
crypt_record (snell_direction_t *dir, bool encrypt, u8 *aad, u16 aad_len, u8 *data, u16 len)
{
  vnet_crypto_op_t op;
  vnet_crypto_op_init (dir->ctx, &op);
  op.type = encrypt ? VNET_CRYPTO_OP_TYPE_ENCRYPT : VNET_CRYPTO_OP_TYPE_DECRYPT;
  op.iv = dir->nonce;
  op.aad = aad;
  op.aad_len = aad_len;
  op.src = op.dst = data;
  op.len = len;
  op.auth = data + len;
  op.auth_len = TAG;
  if (vnet_crypto_process_ops (vlib_get_main (), &op, 0, 1) != 1 ||
      op.status != VNET_CRYPTO_OP_STATUS_COMPLETED)
    return false;
  for (u32 i = 0; i < sizeof (dir->nonce); i++)
    if (++dir->nonce[i])
      return true;
  return false;
}

/* Reserve space for the complete record before consuming either nonce.
   A short FIFO leaves the original datagram in the Session pair. */
static int
send_record (session_t *s, snell_flow_t *f, const snell_config_t *cfg, const u8 *src, u32 n)
{
  const snell_profile_t *p = &cfg->profile;
  bool hello = f->state == HELLO;
  u32 size = hello ? sizeof (udp_hello_t) + cfg->userkey_len : sizeof (udp_request_t) + n;
  u32 salt = hello ? p->salt_len : 0;
  u32 seq = f->tx.seq;
  u32 prefix = snell_prefix (p, seq);
  u32 pad = snell_padding (p, seq, size, prefix);
  u32 total = salt + prefix + sizeof (record_header_t) + TAG + pad + size + TAG;
  svm_fifo_t *tx = s->tx_fifo;
  if (svm_fifo_max_enqueue_prod (tx) < total)
    {
      svm_fifo_add_want_deq_ntf (tx, SVM_FIFO_WANT_DEQ_NOTIF);
      if (svm_fifo_max_enqueue_prod (tx) < total)
	{
	  snell_count (SNELL_BLOCKED);
	  return 0;
	}
    }
  u8 **scratch = &snell_scratch[s->thread_index];
  vec_validate (*scratch, total - 1);
  u8 *out = *scratch;
  if (hello)
    {
      clib_memcpy_fast (out, p->salt_block, salt);
      for (u32 i = 0; i < 16; i++)
	out[p->pos[i]] = f->salt[i] ^ p->mask[i];
    }
  u8 *head = out + salt + prefix;
  u8 *padding = head + sizeof (record_header_t) + TAG;
  u8 *data = padding + pad;
  snell_fill (p, seq, out + salt, prefix);
  record_header_t *header = (record_header_t *) head;
  *header = (record_header_t){ .version = RECORD_VERSION,
			       .padding = clib_host_to_net_u16 (pad),
			       .payload = clib_host_to_net_u16 (size) };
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
  if (!crypt_record (&f->tx, true, out + salt, prefix, head, sizeof (record_header_t)) ||
      !crypt_record (&f->tx, true, padding, pad, data, size))
    {
      explicit_bzero (data, size);
      return -1;
    }
  snell_mix (p, seq, padding, pad, size + TAG);
  f->tx.seq++;
  svm_fifo_seg_t seg = { .data = out, .len = total };
  if (svm_fifo_enqueue_segments (tx, &seg, 1, 0) != total)
    return -1;
  if (svm_fifo_set_event (tx) && session_program_tx_io_evt (s->handle, SESSION_IO_EVT_TX))
    {
      svm_fifo_unset_event (tx);
      return -1;
    }
  return 1;
}

static int
receive (session_t *s, snell_flow_t *f, u32 need)
{
  svm_fifo_t *rx = s->rx_fifo;
  u32 n = clib_min (need - f->received, svm_fifo_max_dequeue_cons (rx));
  if (!n)
    return 0;
  vec_validate (f->buffer, need - 1);
  if (svm_fifo_dequeue (rx, n, f->buffer + f->received) != n)
    return -1;
  if (svm_fifo_needs_deq_ntf (rx, n))
    {
      svm_fifo_clear_deq_ntf (rx);
      if (session_program_transport_io_evt (s->handle, SESSION_IO_EVT_RX))
	return -1;
    }
  f->received += n;
  if (f->received < need)
    return 0;
  f->received = 0;
  return 1;
}

static void
inject (snell_flow_t *f, u8 *data, u32 len)
{
  vlib_main_t *vm = vlib_get_main ();
  u32 bi;
  const udp_endpoint_t *peer = (const udp_endpoint_t *) data;
  if (len < sizeof (*peer) || peer->type != ADDRESS_IP4 || peer->ip.as_u32 != f->target.as_u32 ||
      peer->port != f->dport || len - sizeof (*peer) > 65507 || !vlib_buffer_alloc (vm, &bi, 1))
    goto drop;
  vlib_buffer_t *b = vlib_get_buffer (vm, bi), *last = b;
  vlib_buffer_chain_init (b);
  u32 n = len - sizeof (*peer);
  if (vlib_buffer_chain_append_data_with_alloc (vm, b, &last, data + sizeof (*peer), n) != n)
    {
      vlib_buffer_free_one (vm, bi);
      goto drop;
    }
  b->flags |= VNET_BUFFER_F_LOCALLY_ORIGINATED;
  vnet_buffer (b)->sw_if_index[VLIB_RX] = 0;
  vnet_buffer (b)->sw_if_index[VLIB_TX] = 0;
  vlib_buffer_push_udp (b, f->dport, f->sport);
  /* DF lets the normal IPv4 rewrite enforce the current route MTU. */
  vlib_buffer_push_ip4 (vm, b, &f->target, &f->client, IP_PROTOCOL_UDP, 0);
  vlib_frame_t *frame = vlib_get_frame_to_node (vm, snell_ip4_lookup);
  u32 *buffers = vlib_frame_vector_args (frame);
  buffers[0] = bi;
  frame->n_vectors = 1;
  vlib_put_frame_to_node (vm, snell_ip4_lookup, frame);
  snell_count (SNELL_RX);
  return;
drop:
  snell_count (SNELL_DROPPED);
}

static int
read_record (session_t *s, snell_flow_t *f, const snell_profile_t *p)
{
  if (!f->payload)
    {
      u32 prefix = snell_prefix (p, f->rx.seq);
      int rv = receive (s, f, prefix + sizeof (record_header_t) + TAG);
      if (rv <= 0)
	return rv;
      u8 *head = f->buffer + prefix;
      const record_header_t *header = (const record_header_t *) head;
      if (!crypt_record (&f->rx, false, f->buffer, prefix, head, sizeof (*header)) ||
	  header->version != RECORD_VERSION)
	return -1;
      f->padding = clib_net_to_host_u16 (header->padding);
      f->payload = clib_net_to_host_u16 (header->payload);
      if (!f->payload || (!p->interval && (header->reserved || f->padding)))
	return -1;
    }
  int rv = receive (s, f, f->padding + f->payload + TAG);
  if (rv <= 0)
    return rv;
  snell_mix (p, f->rx.seq++, f->buffer, f->padding, f->payload + TAG);
  u8 *data = f->buffer + f->padding;
  if (!crypt_record (&f->rx, false, f->buffer, f->padding, data, f->payload))
    return -1;
  if (f->state == REPLY)
    {
      if (f->payload != 1 || data[0])
	return -1;
      f->state = READY;
      snell_count (SNELL_READY);
    }
  else
    inject (f, data, f->payload);
  f->payload = 0;
  return 1;
}

static int
handshake (session_t *s, snell_flow_t *f, const snell_config_t *cfg)
{
  int rv;
  if (f->state == TX_KEY)
    {
      if (!f->job)
	return snell_submit (f, cfg, 0);
      rv = snell_collect (f, f->tx.ctx);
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
      rv = receive (s, f, p->salt_len);
      if (rv <= 0)
	return rv;
      u8 salt[16];
      for (u32 i = 0; i < 16; i++)
	salt[i] = p->mask[i] ^ f->buffer[p->pos[i]];
      f->state = RX_KEY;
      return snell_submit (f, cfg, salt);
    }
  if (f->state == RX_KEY)
    {
      rv = snell_collect (f, f->rx.ctx);
      if (rv <= 0)
	return rv;
      f->state = REPLY;
    }
  return read_record (s, f, &cfg->profile);
}

int
snell_service (u32 id, session_t *s, const u8 *payload, u32 size, bool *activity)
{
  snell_flow_t *f = &snell_flows[id];
  const snell_config_t *cfg = pool_elt_at_index (snell_configs, f->config);
  svm_fifo_unset_event (s->rx_fifo);
  if (f->state != READY)
    {
      int rv = handshake (s, f, cfg);
      if (rv < 0)
	goto fail;
      if (!rv)
	return 0;
      *activity = true;
    }
  for (u32 i = 0; i < 32; i++)
    {
      int rv = read_record (s, f, &cfg->profile);
      if (rv < 0)
	goto fail;
      if (!rv)
	break;
      *activity = true;
    }
  if (svm_fifo_max_dequeue_cons (s->rx_fifo))
    f->wake (s->thread_index, id);
  if (!payload)
    return 0;
  if (size > MAX_REQUEST - sizeof (udp_request_t))
    {
      snell_count (SNELL_DROPPED);
      return 1;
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
