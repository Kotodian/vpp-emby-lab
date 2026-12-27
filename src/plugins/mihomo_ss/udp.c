/* SPDX-License-Identifier: Apache-2.0 */
#include <vnet/plugin/plugin.h>
#include <mihomo_ss/ss.h>
#include <mihomo_session/datagram.h>
#include <sodium.h>
#include <time.h>

enum
{
  TAG = 16,
  NONCE = 24,
  MAX_UDP = 65507,
  WINDOW_WORDS = 128
};

typedef CLIB_PACKED (struct {
  u64 sid;
  u64 sequence;
}) packet_t;

typedef CLIB_PACKED (struct {
  u8 type;
  u64 timestamp;
  u16 padding;
}) request_t;

typedef CLIB_PACKED (struct {
  u8 type;
  u64 timestamp;
  u64 client;
  u16 padding;
}) response_t;

typedef CLIB_PACKED (struct {
  u8 type;
  ip4_address_t ip;
  u16 port;
}) target_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u64 client, sequence, rx_key_sid, last_seen;
  ip4_address_t src, dst;
  u32 config, next;
  u16 sport, dport;
  u8 current, sessions;
  bool rx_key_set;
} udp_flow_t;
STATIC_ASSERT_SIZEOF (udp_flow_t, CLIB_CACHE_LINE_BYTES);

typedef struct
{
  u64 sid, highest, bits[WINDOW_WORDS];
} replay_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  replay_t server[2];
} udp_windows_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u8 data[MAX_UDP], nested[MAX_UDP];
} udp_scratch_t;

static udp_flow_t *flows;
static udp_windows_t *windows;
static udp_scratch_t *scratch;
static u32 ip4_lookup;
static mihomo_wake_fn *wake_pair;

void
ss_udp_init (u32 n)
{
  vec_validate_aligned (flows, n - 1, CLIB_CACHE_LINE_BYTES);
  vec_validate_aligned (windows, n - 1, CLIB_CACHE_LINE_BYTES);
  vec_validate_aligned (scratch, vlib_get_n_threads () - 1, CLIB_CACHE_LINE_BYTES);
  for (u32 i = 0; i < n; i++)
    flows[i].config = ~0u;
  ip4_lookup = vlib_get_node_by_name (vlib_get_main (), (u8 *) "ip4-lookup")->index;
  wake_pair = vlib_get_plugin_symbol ("mihomo_session_plugin.so", "mihomo_session_wake_pair");
}

static bool
enabled (u32 config)
{
  return ss_config (config)->udp && wake_pair;
}

static void
prepare (u32 config, u32 id, session_endpoint_cfg_t *ep, const ip4_address_t *src, u16 sport,
	 const ip4_address_t *dst, u16 dport)
{
  const ss_config_t *cfg = ss_config (config);
  udp_flow_t *f = &flows[id];
  *f = (udp_flow_t){ .config = config, .src = *src, .dst = *dst, .sport = sport, .dport = dport };
  randombytes_buf (&f->client, sizeof (f->client));
  ep->ip.ip4 = cfg->server;
  ep->port = cfg->port;
}

static void
link_next (u32 id, u32 next)
{
  flows[id].next = next;
}

static bool
release (u32 id)
{
  udp_flow_t *f = &flows[id];
  if (f->config == ~0u)
    return true;
  u8 cipher = ss_config (f->config)->cipher;
  if (cipher != SS_CHACHA)
    {
      vnet_crypto_ctx_set_cipher_key (ss_ctx (id, cipher, true), 0, 0);
      vnet_crypto_ctx_set_cipher_key (ss_ctx (id, cipher, false), 0, 0);
    }
  *f = (udp_flow_t){ .config = ~0u };
  return true;
}

static int
encode (u32 id, const ss_config_t *cfg, u8 *wire, const u8 *payload, u32 size)
{
  udp_flow_t *f = &flows[id];
  bool chacha = cfg->cipher == SS_CHACHA;
  u32 pad =
    f->dport == clib_host_to_net_u16 (53) && size < 900 ? 1 + randombytes_uniform (900 - size) : 0;
  u32 prefix = chacha ? NONCE + sizeof (packet_t) : 16 * cfg->key_count;
  u32 len = prefix + sizeof (request_t) + pad + sizeof (target_t) + size + TAG;
  if (len > MAX_UDP)
    return 0;
  if (f->sequence == ~0ULL)
    return -1;
  u8 *header = wire + (chacha ? NONCE : 0);
  packet_t *p = (packet_t *) header;
  p->sid = f->client;
  p->sequence = clib_host_to_net_u64 (f->sequence);
  request_t *req = (request_t *) (wire + prefix);
  *req = (request_t){ .timestamp = clib_host_to_net_u64 (time (0)),
		      .padding = clib_host_to_net_u16 (pad) };
  u8 *padding = (u8 *) (req + 1);
  clib_memset (padding, 0, pad);
  target_t *target = (target_t *) (padding + pad);
  *target = (target_t){ .type = 1, .ip = f->dst, .port = f->dport };
  clib_memcpy_fast (target + 1, payload, size);
  if (chacha)
    {
      randombytes_buf (wire, NONCE);
      if (crypto_aead_xchacha20poly1305_ietf_encrypt (header, 0, header, len - NONCE - TAG, 0, 0, 0,
						      wire, ss_user_key (cfg)))
	return -1;
    }
  else
    {
      vnet_crypto_ctx_t *ctx = ss_ctx (id, cfg->cipher, true);
      if (!f->sequence && !ss_set_session_key (ctx, cfg, header, 8))
	return -1;
      for (u32 i = 0; i + 1 < cfg->key_count; i++)
	{
	  u8 *eih = header + 16 * (i + 1);
	  for (u32 j = 0; j < 16; j++)
	    eih[j] = cfg->hashes[i][j] ^ header[j];
	  if (!ss_block (ss_main.udp_keys[f->config].ctx[i], true, eih))
	    return -1;
	}
      if (!ss_aead (ctx, true, header + 4, wire + prefix, wire + prefix, len - prefix - TAG) ||
	  !ss_block (ss_main.udp_keys[f->config].ctx[0], true, header))
	return -1;
    }
  f->sequence++;
  return len;
}

/* Only authenticated packets for this client and target advance the window.
   Keep the previous server session for reordered packets during a rollover. */
static bool
accept_packet (u32 id, const packet_t *p, u64 now)
{
  udp_flow_t *f = &flows[id];
  replay_t *slots = windows[id].server;
  u8 index = f->current;
  if (!f->sessions || slots[index].sid != p->sid)
    {
      index ^= 1;
      if (f->sessions < 2 || slots[index].sid != p->sid)
	{
	  if (f->sessions == 2 && now < f->last_seen + 60)
	    return false;
	  slots[index] = (replay_t){ .sid = p->sid };
	  if (f->sessions)
	    f->last_seen = now;
	  f->sessions = clib_min (2, f->sessions + 1);
	  f->current = index;
	}
    }
  replay_t *w = &slots[index];
  u64 seq = clib_net_to_host_u64 (p->sequence);
  u64 word = seq >> 6;
  if (seq > w->highest)
    {
      u64 skip = clib_min (word - (w->highest >> 6), WINDOW_WORDS);
      for (u32 i = 0; i < skip; i++)
	w->bits[(word - i) & (WINDOW_WORDS - 1)] = 0;
      w->highest = seq;
    }
  else if (w->highest - seq > 64 * (WINDOW_WORDS - 1))
    return false;
  u64 *bits = &w->bits[word & (WINDOW_WORDS - 1)];
  u64 mask = 1ULL << (seq & 63);
  if (*bits & mask)
    return false;
  *bits |= mask;
  if (index != f->current)
    f->last_seen = now;
  return true;
}

static u8 *
decode (u32 id, const ss_config_t *cfg, u8 *wire, u32 *size)
{
  udp_flow_t *f = &flows[id];
  bool chacha = cfg->cipher == SS_CHACHA;
  u32 prefix = chacha ? NONCE : 0;
  if (*size < prefix + sizeof (packet_t) + sizeof (response_t) + sizeof (target_t) + TAG)
    return 0;
  packet_t *p = (packet_t *) (wire + prefix);
  u8 *body = (u8 *) (p + 1);
  u32 len = *size - prefix - sizeof (*p) - TAG;
  if (chacha)
    {
      if (crypto_aead_xchacha20poly1305_ietf_decrypt (wire + NONCE, 0, 0, wire + NONCE,
						      *size - NONCE, 0, 0, wire, ss_user_key (cfg)))
	return 0;
    }
  else
    {
      if (!ss_block (ss_main.udp_keys[f->config].ctx[cfg->key_count - 1], false, wire))
	return 0;
      vnet_crypto_ctx_t *ctx = ss_ctx (id, cfg->cipher, false);
      if (!f->rx_key_set || f->rx_key_sid != p->sid)
	{
	  f->rx_key_set = ss_set_session_key (ctx, cfg, wire, 8);
	  if (!f->rx_key_set)
	    return 0;
	  f->rx_key_sid = p->sid;
	}
      if (!ss_aead (ctx, false, wire + 4, body, body, len))
	return 0;
    }
  response_t *res = (response_t *) body;
  u64 now = time (0), timestamp = clib_net_to_host_u64 (res->timestamp);
  u32 skip = sizeof (*res) + clib_net_to_host_u16 (res->padding);
  if (res->type != 1 || res->client != f->client || timestamp < now - 30 || timestamp > now + 30 ||
      skip + sizeof (target_t) > len)
    return 0;
  target_t *target = (target_t *) (body + skip);
  if (target->type != 1 || target->ip.as_u32 != f->dst.as_u32 || target->port != f->dport ||
      !accept_packet (id, p, now))
    return 0;
  *size = len - skip - sizeof (*target);
  return (u8 *) (target + 1);
}

static int
encode_chain (u32 id, const u8 **payload, u32 size)
{
  udp_scratch_t *worker = &scratch[vlib_get_thread_index ()];
  u8 *wire = worker->data;
  int len = size;
  for (u32 slot = id; slot; slot = flows[slot].next)
    {
      len = encode (slot, ss_config (flows[slot].config), wire, *payload, len);
      if (len <= 0)
	break;
      *payload = wire;
      wire = wire == worker->data ? worker->nested : worker->data;
    }
  return len;
}

static u8 *
decode_chain (u32 id, u8 *data, u32 *size)
{
  u32 layers[MIHOMO_DIALER_DEPTH], count = 0;
  for (u32 slot = id; slot; slot = flows[slot].next)
    {
      if (count == MIHOMO_DIALER_DEPTH)
	return 0;
      layers[count++] = slot;
    }
  while (count && data)
    {
      u32 slot = layers[--count];
      data = decode (slot, ss_config (flows[slot].config), data, size);
    }
  return data;
}

static const mihomo_packet_codec_t codec = { .encode = encode_chain, .decode = decode_chain };

static int
service (u32 id, session_t *s, const u8 *payload, u32 size, bool *activity)
{
  vlib_main_t *vm = vlib_get_main ();
  udp_flow_t *f = &flows[id];
  u32 tail = id;
  while (flows[tail].next)
    tail = flows[tail].next;
  const ss_config_t *cfg = ss_config (flows[tail].config);
  u8 *wire = scratch[vm->thread_index].data;
  vlib_frame_t *frame = 0;
  svm_fifo_t *rx = s->rx_fifo;
  svm_fifo_unset_event (rx);
  u32 head = rx->shr->head;
  int rv = 1;
  for (u32 i = 0; i < 32; i++)
    {
      session_dgram_hdr_t hdr;
      u32 available = svm_fifo_max_dequeue_cons (rx);
      if (available < sizeof (hdr))
	break;
      if (svm_fifo_peek (rx, 0, sizeof (hdr), (u8 *) &hdr) != sizeof (hdr) ||
	  hdr.data_length > available - sizeof (hdr))
	{
	  rv = -1;
	  break;
	}
      u32 len = hdr.data_length;
      if (hdr.is_ip4 && hdr.rmt_ip.ip4.as_u32 == cfg->server.as_u32 && hdr.rmt_port == cfg->port &&
	  len <= MAX_UDP && svm_fifo_peek (rx, sizeof (hdr), len, wire) == len)
	{
	  u8 *plain = decode_chain (id, wire, &len);
	  if (plain)
	    {
	      *activity = true;
	      mihomo_udp_emit (vm, ip4_lookup, &frame, f->dst, f->dport, f->src, f->sport, plain,
			       len);
	    }
	}
      svm_fifo_dequeue_drop (rx, sizeof (hdr) + hdr.data_length);
    }
  u32 consumed = rx->shr->head - head;
  if (consumed && svm_fifo_needs_deq_ntf (rx, consumed))
    {
      svm_fifo_clear_deq_ntf (rx);
      if (session_program_transport_io_evt (s->handle, SESSION_IO_EVT_RX))
	rv = -1;
    }
  if (rv > 0 && svm_fifo_max_dequeue_cons (rx))
    wake_pair (s->thread_index, id);
  if (rv > 0 && payload)
    {
      int len = encode_chain (id, &payload, size);
      if (len < 0)
	rv = -1;
      else if (len)
	{
	  udp_connection_t *uc = udp_connection_get (s->connection_index, s->thread_index);
	  if (!mihomo_udp_emit (vm, ip4_lookup, &frame, uc->c_lcl_ip4, uc->c_lcl_port, cfg->server,
				cfg->port, (u8 *) payload, len))
	    rv = MIHOMO_DGRAM_DROPPED;
	}
      else
	rv = MIHOMO_DGRAM_DROPPED;
    }
  if (frame)
    vlib_put_frame_to_node (vm, ip4_lookup, frame);
  return rv;
}

const mihomo_dgram_vft_t ss_datagram = {
  .native_udp = true,
  .codec = &codec,
  .link = link_next,
  .enabled = enabled,
  .prepare = prepare,
  .service = service,
  .release = release,
};
