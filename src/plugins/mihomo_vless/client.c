/* SPDX-License-Identifier: Apache-2.0 */

#include <vnet/plugin/plugin.h>
#include <vppinfra/mhash.h>
#include <vnet/session/session.h>
#include <vpp/app/version.h>
#include <mihomo_session/outbound.h>
#include <mihomo_vless/vless.h>
#include <mihomo_session/datagram.h>
#include <mihomo_vless/xudp.h>
#include <vlibapi/api.h>
#include <vlib/api/api.h>
#include <vnet/ip/ip_types_api.h>
#include <mihomo_vless/mihomo_vless.api_enum.h>
#include <mihomo_vless/mihomo_vless.api_types.h>

typedef struct
{
  mihomo_xhttp_endpoint_t endpoint;
  u8 uuid[16];
  u8 name[128];
  bool xudp;
  u8 encryption;
  u8 public_key[1184];
  u32 probes;
  vless_ticket_t *tickets;
} vless_config_t;

enum
{
  OPENED,
  CLOSED,
  ERRORS,
  TX_BYTES,
  RX_BYTES,
  N_COUNTERS,
};

typedef struct
{
  vless_config_t *configs;
  vless_flow_t *flows;
  u32 ip4_lookup;
  mihomo_session_stream_fn *set_stream;
  mihomo_session_target_domain_fn *target_domain;
  u16 msg_id_base;
  mhash_t config_by_name;
  vlib_simple_counter_main_t counters[N_COUNTERS];
} vless_main_t;

static vless_main_t vless_main = {
  .counters = {
    [OPENED] = { .stat_segment_name = "/mihomo/vless/opened" },
    [CLOSED] = { .stat_segment_name = "/mihomo/vless/closed" },
    [ERRORS] = { .stat_segment_name = "/mihomo/vless/errors" },
    [TX_BYTES] = { .stat_segment_name = "/mihomo/vless/tx-bytes" },
    [RX_BYTES] = { .stat_segment_name = "/mihomo/vless/rx-bytes" },
  },
};

#define REPLY_MSG_ID_BASE vless_main.msg_id_base
#include <vlibapi/api_helper_macros.h>

static inline void
count (u32 metric, u32 n)
{
  vlib_increment_simple_counter (&vless_main.counters[metric], vlib_get_thread_index (), 0, n);
}

static void
cleanup (vless_flow_t *f)
{
  if (f->crypto)
    {
      vless_crypto_close (f->crypto);
      f->crypto = 0;
    }
}

/* The XHTTP callback owner chooses its ticket after the dial has been
   bound. Never publish Session READY until the encrypted request is sent. */
static int
send_request (vless_flow_t *f, const char *domain)
{
  if (f->encrypted_config && !f->negotiated)
    {
      if (!f->crypto)
	{
	  vless_config_t *cfg = pool_elt_at_index (vless_main.configs, f->encrypted_config - 1);
	  f->crypto =
	    vless_crypto_open (f->handle, cfg->public_key, &cfg->tickets[vlib_get_thread_index ()]);
	  if (!f->crypto)
	    return -1;
	}
      int rv = vless_crypto_handshake (f->crypto, f->handle);
      if (rv <= 0)
	return rv;
      f->negotiated = true;
    }
  return vless_write_request (f, domain);
}

static void
finish (u32 id, bool error, bool notify)
{
  vless_flow_t *f = &vless_main.flows[id];
  mihomo_stream_notify_fn *callback = f->notify;
  if (error)
    count (ERRORS, 1);
  count (CLOSED, 1);
  cleanup (f);
  clib_memset (f, 0, sizeof (*f));
  if (notify)
    callback (id, error ? MIHOMO_STREAM_ERROR : MIHOMO_STREAM_EOF);
}

static void
on_event (u64 cookie, u64 handle, mihomo_xhttp_event_t event)
{
  /* Session pins the pair index until finish or close. A READY callback
   * hands it to the RX owner, which supplies the handle on later events. */
  if (PREDICT_FALSE (!cookie || cookie >= vec_len (vless_main.flows)))
    return;
  u32 id = cookie;
  vless_flow_t *f = &vless_main.flows[id];
  if (PREDICT_FALSE (!f->notify || (f->handle != SESSION_INVALID_HANDLE && f->handle != handle)))
    return;
  switch (event)
    {
    case XHTTP_BOUND:
      return;
    case XHTTP_LOCAL_ERROR:
    case XHTTP_FAILED:
    case XHTTP_TIMEOUT:
      finish (id, true, true);
      return;
    case XHTTP_EOF:
      finish (id, !vless_response_complete (f) || (f->crypto && !vless_crypto_complete (f->crypto)),
	      true);
      return;
    case XHTTP_READY:
      f->handle = handle;
      break;
    case XHTTP_WRITABLE:
      f->blocked = false;
      break;
    case XHTTP_READABLE:
      break;
    }
  if (f->request_sent < f->request_size)
    {
      if (event == XHTTP_READABLE && (!f->encrypted_config || f->negotiated))
	return;
      const char *domain =
	f->request.address_type == VLESS_ADDRESS_DOMAIN ? vless_main.target_domain (id) : 0;
      int rv = send_request (f, domain);
      if (rv < 0)
	{
	  mihomo_xhttp_close (handle);
	  finish (id, true, true);
	}
      else if (rv)
	f->notify (id, MIHOMO_STREAM_READY);
      else if (event == XHTTP_READY && f->encrypted_config)
	f->notify (id, MIHOMO_STREAM_BOUND);
      return;
    }
  f->notify (id, MIHOMO_STREAM_IO);
}

static int
start_flow (u32 index, u32 id, const ip4_address_t *target, u16 port,
	    mihomo_stream_notify_fn *notify, bool xudp)
{
  vless_config_t *cfg = pool_elt_at_index (vless_main.configs, index);
  vless_flow_t *f = &vless_main.flows[id];
  f->handle = SESSION_INVALID_HANDLE;
  f->notify = notify;
  f->encrypted_config = cfg->encryption ? index + 1 : 0;
  vless_init_request (f, cfg->uuid, target, port,
		      !xudp && vless_main.target_domain ? vless_main.target_domain (id) : 0);
  if (xudp)
    {
      f->request.command = VLESS_CMD_MUX;
      f->request_size = STRUCT_OFFSET_OF (vless_ip4_request_t, dst_port);
    }
  count (OPENED, 1);
  int rv = mihomo_xhttp_open (&cfg->endpoint, id, on_event);
  if (rv)
    finish (id, true, false);
  return rv;
}

static int
open_stream (u32 index, u32 id, const ip4_address_t *target, u16 port,
	     mihomo_stream_notify_fn *notify)
{
  return start_flow (index, id, target, port, notify, false);
}

static bool
xudp_enabled (u32 config)
{
  return pool_elt_at_index (vless_main.configs, config)->xudp;
}

static int
open_packet (u32 index, u32 id, const mihomo_tuple_t *client, const ip4_address_t *target, u16 port,
	     const mihomo_packet_codec_t *codec, u8 *block, mihomo_stream_notify_fn *notify)
{
  xudp_flow_t *x = (xudp_flow_t *) block;
  *x = (xudp_flow_t){ .client = *client, .codec = codec };
  return start_flow (index, id, target, port, notify, true);
}

static int
pump_packet (u32 id, u8 *block, const u8 *data, u32 size, bool *activity)
{
  vlib_main_t *vm = vlib_get_main ();
  vless_flow_t *f = &vless_main.flows[id];
  xudp_flow_t *x = (xudp_flow_t *) block;
  vlib_frame_t *batch = 0;
  int rv = 0;
  for (u32 i = 0; i < 32; i++)
    {
      u8 *payload;
      rv = xudp_read (f, x, &payload);
      if (rv <= 0)
	break;
      if (payload)
	{
	  u32 n = rv;
	  if (x->codec)
	    payload = x->codec->decode (id, payload, &n);
	  if (payload)
	    {
	      *activity = true;
	      count (RX_BYTES, rv);
	      mihomo_udp_emit (vm, vless_main.ip4_lookup, &batch, x->client.dst, x->client.dport,
			       x->client.src, x->client.sport, payload, n);
	    }
	}
    }
  if (batch)
    vlib_put_frame_to_node (vm, vless_main.ip4_lookup, batch);
  if (rv > 0)
    f->notify (id, MIHOMO_STREAM_IO);
  if (rv < 0)
    goto fail;
  if (!data || f->blocked)
    return 0;
  int n = x->codec ? x->codec->encode (id, &data, size) : (int) size;
  if (n < 0)
    goto fail;
  if (!n || n > XUDP_MAX_PAYLOAD)
    return MIHOMO_DGRAM_DROPPED;
  rv = xudp_write (f, x, data, n);
  if (rv < 0)
    goto fail;
  f->blocked = !rv;
  if (rv)
    count (TX_BYTES, n);
  return rv;
fail:
  f->failed = true;
  return -1;
}

static const mihomo_dgram_vft_t xudp = {
  .enabled = xudp_enabled,
  .open = open_packet,
  .pump = pump_packet,
};

static int
read_stream (u32 id, u8 *dst, u32 size)
{
  vless_flow_t *f = &vless_main.flows[id];
  int n = vless_read_payload (f, dst, size);
  if (n < 0)
    f->failed = true;
  else if (n)
    count (RX_BYTES, n);
  return n;
}

static int
write_stream (u32 id, const u8 *src, u32 size)
{
  vless_flow_t *f = &vless_main.flows[id];
  if (f->blocked)
    return 0;
  int n = vless_write (f, src, size);
  f->blocked = n >= 0 && (u32) n < size;
  if (n < 0)
    f->failed = true;
  else if (n)
    count (TX_BYTES, n);
  return n;
}

static void
close_stream (u32 id)
{
  vless_flow_t *f = &vless_main.flows[id];
  mihomo_xhttp_close (f->handle);
  finish (id, f->failed, false);
}

static const mihomo_stream_vft_t vft = {
  .open = open_stream,
  .datagram = &xudp,
  .read = read_stream,
  .write = write_stream,
  .close = close_stream,
};

static int
probe_prepare (const u8 *name, vless_flow_t *flow, mihomo_xhttp_endpoint_t *ep,
	       const ip4_address_t *target, u16 port, const char *domain)
{
  uword *index = vless_main.flows ? mhash_get (&vless_main.config_by_name, name) : 0;
  if (!index)
    return VNET_API_ERROR_UNSUPPORTED;
  vless_config_t *cfg = pool_elt_at_index (vless_main.configs, *index);
  *ep = cfg->endpoint;
  /* HTTPS uses the native Session stream and pins via its pair. */
  if (!flow)
    return 0;
  if (cfg->encryption)
    {
      cfg->probes++;
      flow->encrypted_config = *index + 1;
    }
  flow->handle = SESSION_INVALID_HANDLE;
  vless_init_request (flow, cfg->uuid, target, port, domain);
  return 0;
}

static void
probe_unpin (vless_flow_t *flow)
{
  if (flow->encrypted_config)
    {
      vless_config_t *cfg = pool_elt_at_index (vless_main.configs, flow->encrypted_config - 1);
      ASSERT (cfg->probes);
      cfg->probes--;
    }
}

__clib_export const vless_probe_vft_t mihomo_vless_probe = {
  .prepare = probe_prepare,
  .open = xh_probe_open,
  .cancel = xh_probe_cancel,
  .request = send_request,
  .write = vless_write,
  .read = vless_read_payload,
  .close = mihomo_xhttp_close,
  .cleanup = cleanup,
  .unpin = probe_unpin,
};

static void
free_tickets (vless_config_t *cfg)
{
  if (cfg->tickets)
    {
      explicit_bzero (cfg->tickets, vec_len (cfg->tickets) * sizeof (*cfg->tickets));
      vec_free (cfg->tickets);
    }
}

static int
configure (vl_api_mihomo_vless_add_del_t *mp)
{
  if (!mihomo_valid_field (mp->name, sizeof (mp->name), 0))
    return VNET_API_ERROR_INVALID_VALUE;
  const char *name = (const char *) mp->name;
  uword *index = vless_main.flows ? mhash_get (&vless_main.config_by_name, mp->name) : 0;
  vless_config_t *old = index ? pool_elt_at_index (vless_main.configs, *index) : 0;
  if (!mp->is_add)
    {
      if (!old)
	return 0;
      if (old->probes)
	return VNET_API_ERROR_RSRC_IN_USE;
      int rv = vless_main.set_stream (name, 0, old - vless_main.configs);
      if (!rv)
	{
	  free_tickets (old);
	  clib_memset (old, 0, sizeof (*old));
	  mhash_unset (&vless_main.config_by_name, mp->name, 0);
	  pool_put (vless_main.configs, old);
	}
      return rv;
    }

  vless_config_t next;
  clib_memset (&next, 0, sizeof (next));
  mihomo_xhttp_endpoint_t *ep = &next.endpoint;
  next.xudp = mp->xudp;
  ip4_address_decode (mp->server, &ep->ip.ip4);
  if (!mihomo_valid_endpoint (&ep->ip.ip4, mp->port) ||
      !mihomo_valid_field (mp->hostname, sizeof (mp->hostname), "/?# \t\r\n\v\f") ||
      !mihomo_valid_field (mp->path, sizeof (mp->path), "# \t\r\n\v\f"))
    return VNET_API_ERROR_INVALID_VALUE;
  ep->is_ip4 = true;
  ep->port = clib_host_to_net_u16 (mp->port);
  clib_memcpy_fast (ep->hostname, mp->hostname, sizeof (ep->hostname));
  clib_memcpy_fast (ep->path, mp->path, sizeof (ep->path));
  clib_memcpy_fast (next.name, mp->name, sizeof (next.name));
  clib_memcpy_fast (next.uuid, mp->uuid, sizeof (next.uuid));
  if (mp->encryption > 1 ||
      (!mp->encryption && memcmp (mp->public_key, next.public_key, sizeof (next.public_key))))
    return VNET_API_ERROR_INVALID_VALUE;
  next.encryption = mp->encryption;
  clib_memcpy_fast (next.public_key, mp->public_key, sizeof (next.public_key));
  if (old && !memcmp (old, &next, STRUCT_OFFSET_OF (vless_config_t, probes)))
    return 0;
  if (next.encryption)
    {
      int rv = vless_crypto_validate (next.public_key);
      if (rv)
	return rv;
    }
  if (old && old->probes)
    return VNET_API_ERROR_RSRC_IN_USE;
  if (!vless_main.set_stream || !session_main_is_enabled ())
    return VNET_API_ERROR_FEATURE_DISABLED;
  if (!vless_main.flows)
    {
      if (mihomo_xhttp_attach ())
	return VNET_API_ERROR_INIT_FAILED;
      mhash_init_c_string (&vless_main.config_by_name, sizeof (uword));
      vec_validate_aligned (vless_main.flows, vlib_get_n_threads () * PAIRS_PER_WORKER,
			    CLIB_CACHE_LINE_BYTES);
      for (u32 i = 0; i < ARRAY_LEN (vless_main.counters); i++)
	vlib_validate_simple_counter (&vless_main.counters[i], 0);
    }
  vless_config_t *cfg = old;
  if (!cfg)
    pool_get (vless_main.configs, cfg);
  int rv = vless_main.set_stream (name, &vft, cfg - vless_main.configs);
  if (!rv)
    {
      if (old)
	free_tickets (old);
      if (next.encryption)
	vec_validate_aligned (next.tickets, vlib_get_n_threads () - 1, CLIB_CACHE_LINE_BYTES);
      clib_memcpy_fast (cfg, &next, sizeof (next));
    }
  else if (!old)
    pool_put (vless_main.configs, cfg);
  if (!rv && !old)
    mhash_set (&vless_main.config_by_name, mp->name, cfg - vless_main.configs, 0);
  return rv;
}

static void
vl_api_mihomo_vless_add_del_t_handler (vl_api_mihomo_vless_add_del_t *mp)
{
  vl_api_mihomo_vless_add_del_reply_t *rmp;
  int rv = configure (mp);
  REPLY_MACRO_END (VL_API_MIHOMO_VLESS_ADD_DEL_REPLY);
}

static void
vl_api_mihomo_vless_dump_t_handler (vl_api_mihomo_vless_dump_t *mp)
{
  vl_api_registration_t *rp = vl_api_client_index_to_registration (mp->client_index);
  vl_api_mihomo_vless_details_t *rmp;
  u32 context = mp->context;
  vless_config_t *cfg;
  if (!rp)
    return;
  pool_foreach (cfg, vless_main.configs)
    {
      mihomo_xhttp_endpoint_t *ep = &cfg->endpoint;
      REPLY_MACRO_DETAILS4_END (
	VL_API_MIHOMO_VLESS_DETAILS, rp, context, ({
	  clib_memcpy_fast (rmp->name, cfg->name, sizeof (cfg->name));
	  ip4_address_encode (&ep->ip.ip4, rmp->server);
	  rmp->port = clib_net_to_host_u16 (ep->port);
	  rmp->xudp = cfg->xudp;
	  rmp->encryption = cfg->encryption;
	  clib_memcpy_fast (rmp->public_key, cfg->public_key, sizeof (cfg->public_key));
	  clib_memcpy_fast (rmp->hostname, ep->hostname, sizeof (ep->hostname));
	  clib_memcpy_fast (rmp->path, ep->path, sizeof (ep->path));
	  clib_memcpy_fast (rmp->uuid, cfg->uuid, sizeof (cfg->uuid));
	}));
    }
}

#include <mihomo_vless/mihomo_vless.api.c>

static clib_error_t *
vless_init (vlib_main_t *vm)
{
  vless_main.ip4_lookup = vlib_get_node_by_name (vm, (u8 *) "ip4-lookup")->index;
  vless_main.target_domain =
    vlib_get_plugin_symbol ("mihomo_session_plugin.so", "mihomo_session_target_domain");
  vless_main.set_stream =
    vlib_get_plugin_symbol ("mihomo_session_plugin.so", "mihomo_session_set_stream");
  return 0;
}

VLIB_INIT_FUNCTION (vless_init);

static clib_error_t *
vless_api_init (vlib_main_t *vm)
{
  vless_main.msg_id_base = setup_message_id_table ();
  vl_api_set_msg_thread_safe (vlibapi_get_main (),
			      vless_main.msg_id_base + VL_API_MIHOMO_VLESS_DUMP, 1);
  /* The generated handler registration enables tracing unconditionally. */
  my_api_main->msg_data[vless_main.msg_id_base + VL_API_MIHOMO_VLESS_ADD_DEL].trace_enable = 0;
  my_api_main->msg_data[vless_main.msg_id_base + VL_API_MIHOMO_VLESS_DETAILS].trace_enable = 0;
  return 0;
}

VLIB_API_INIT_FUNCTION (vless_api_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Mihomo VLESS TCP and XUDP over XHTTP",
};
