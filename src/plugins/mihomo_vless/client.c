/* SPDX-License-Identifier: Apache-2.0 */

#include <vnet/plugin/plugin.h>
#include <vnet/session/session.h>
#include <vpp/app/version.h>
#include <mihomo_session/pair.h>
#include <mihomo_vless/codec.h>
#include <vlibapi/api.h>
#include <vlib/api/api.h>
#include <vnet/ip/ip_types_api.h>
#include <mihomo_vless/mihomo_vless.api_enum.h>
#include <mihomo_vless/mihomo_vless.api_types.h>

static u16 msg_id_base;
#define REPLY_MSG_ID_BASE msg_id_base
#include <vlibapi/api_helper_macros.h>

typedef struct
{
  mihomo_xhttp_endpoint_t endpoint;
  u8 uuid[16];
  u8 name[128];
} vless_config_t;

/* The Session pair pins this slot through the final notification. Only
   the callback owner accesses it after open publishes the XHTTP dial. */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u64 handle;
  mihomo_stream_notify_fn *notify;
  vless_codec_t codec;
  bool failed;
  bool blocked;
} vless_flow_t;

STATIC_ASSERT_SIZEOF (vless_flow_t, CLIB_CACHE_LINE_BYTES);

static vless_config_t *configs;
static vless_flow_t *flows;
static const mihomo_xhttp_vft_t *io;
static mihomo_session_stream_fn *set_stream;

enum
{
  OPENED,
  CLOSED,
  ERRORS,
  TX_BYTES,
  RX_BYTES,
};

static vlib_simple_counter_main_t counters[] = {
  [OPENED] = { .stat_segment_name = "/mihomo/vless/opened" },
  [CLOSED] = { .stat_segment_name = "/mihomo/vless/closed" },
  [ERRORS] = { .stat_segment_name = "/mihomo/vless/errors" },
  [TX_BYTES] = { .stat_segment_name = "/mihomo/vless/tx-bytes" },
  [RX_BYTES] = { .stat_segment_name = "/mihomo/vless/rx-bytes" },
};

static inline void
count (u32 metric, u32 n)
{
  vlib_increment_simple_counter (&counters[metric], vlib_get_thread_index (), 0, n);
}

static void
finish (u32 id, bool error, bool notify)
{
  vless_flow_t *f = &flows[id];
  mihomo_stream_notify_fn *callback = f->notify;
  if (error)
    count (ERRORS, 1);
  count (CLOSED, 1);
  clib_memset (f, 0, sizeof (*f));
  if (notify)
    callback (id, error ? MIHOMO_STREAM_ERROR : MIHOMO_STREAM_EOF);
}

static void
on_event (u64 cookie, u64 handle, mihomo_xhttp_event_t event)
{
  u32 id = cookie;
  vless_flow_t *f = &flows[id];
  switch (event)
    {
    case XHTTP_FAILED:
    case XHTTP_TIMEOUT:
      finish (id, true, true);
      return;
    case XHTTP_EOF:
      finish (id, !vless_header_complete (&f->codec), true);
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
  if (f->codec.sent < sizeof (f->codec.request))
    {
      if (event == XHTTP_READABLE)
	return;
      int rv = vless_send_header (&f->codec, io, handle);
      if (rv < 0)
	{
	  io->close (handle);
	  finish (id, true, true);
	}
      else if (rv)
	f->notify (id, MIHOMO_STREAM_READY);
      return;
    }
  f->notify (id, MIHOMO_STREAM_IO);
}

static int
open_stream (u32 index, u32 id, const ip4_address_t *target, u16 port,
	     mihomo_stream_notify_fn *notify)
{
  vless_config_t *cfg = pool_elt_at_index (configs, index);
  vless_flow_t *f = &flows[id];
  f->notify = notify;
  vless_encode (&f->codec, cfg->uuid, target, port);
  count (OPENED, 1);
  int rv = io->open (&cfg->endpoint, id, on_event);
  if (rv)
    finish (id, true, false);
  return rv;
}

static int
read_stream (u32 id, u8 *dst, u32 size)
{
  vless_flow_t *f = &flows[id];
  int n = vless_receive (&f->codec, io, f->handle, dst, size);
  if (n < 0)
    f->failed = true;
  else if (n)
    count (RX_BYTES, n);
  return n;
}

static int
write_stream (u32 id, const u8 *src, u32 size)
{
  vless_flow_t *f = &flows[id];
  if (f->blocked)
    return 0;
  int n = io->write (f->handle, src, size);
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
  vless_flow_t *f = &flows[id];
  io->close (f->handle);
  finish (id, f->failed, false);
}

static const mihomo_stream_vft_t vft = {
  .open = open_stream,
  .read = read_stream,
  .write = write_stream,
  .close = close_stream,
};

static bool
valid_field (const u8 *s, u32 n, const char *forbidden)
{
  u32 len = strnlen ((const char *) s, n);
  if (!len || len == n || strpbrk ((const char *) s, forbidden))
    return false;
  for (u32 i = len + 1; i < n; i++)
    if (s[i])
      return false;
  return true;
}

static int
configure (vl_api_mihomo_vless_add_del_t *mp)
{
  if (!valid_field (mp->name, sizeof (mp->name), ""))
    return VNET_API_ERROR_INVALID_VALUE;
  const char *name = (const char *) mp->name;
  vless_config_t *cfg, *old = 0;
  pool_foreach (cfg, configs)
    if (!strcmp (name, (const char *) cfg->name))
      {
	old = cfg;
	break;
      }
  if (!mp->is_add)
    {
      if (!old)
	return 0;
      int rv = set_stream (name, 0, old - configs);
      if (!rv)
	{
	  clib_memset (old, 0, sizeof (*old));
	  pool_put (configs, old);
	}
      return rv;
    }

  vless_config_t next;
  clib_memset (&next, 0, sizeof (next));
  mihomo_xhttp_endpoint_t *ep = &next.endpoint;
  ip4_address_decode (mp->server, &ep->ip.ip4);
  if (!mp->port || !ep->ip.ip4.as_u32 || ip4_address_is_multicast (&ep->ip.ip4) ||
      ip4_address_is_global_broadcast (&ep->ip.ip4) ||
      !valid_field (mp->hostname, sizeof (mp->hostname), "/?# \t\r\n\v\f") ||
      !valid_field (mp->path, sizeof (mp->path), "# \t\r\n\v\f"))
    return VNET_API_ERROR_INVALID_VALUE;
  ep->is_ip4 = true;
  ep->port = clib_host_to_net_u16 (mp->port);
  clib_memcpy_fast (ep->hostname, mp->hostname, sizeof (ep->hostname));
  clib_memcpy_fast (ep->path, mp->path, sizeof (ep->path));
  clib_memcpy_fast (next.name, mp->name, sizeof (next.name));
  clib_memcpy_fast (next.uuid, mp->uuid, sizeof (next.uuid));
  if (old && !memcmp (old, &next, sizeof (next)))
    return 0;
  if (!io || !set_stream || !session_main_is_enabled ())
    return VNET_API_ERROR_FEATURE_DISABLED;
  if (!flows)
    {
      if (io->attach ())
	return VNET_API_ERROR_INIT_FAILED;
      vec_validate_aligned (flows, vlib_get_n_threads () * PAIRS_PER_WORKER, CLIB_CACHE_LINE_BYTES);
      for (u32 i = 0; i < ARRAY_LEN (counters); i++)
	vlib_validate_simple_counter (&counters[i], 0);
    }
  cfg = old;
  if (!cfg)
    pool_get (configs, cfg);
  int rv = set_stream (name, &vft, cfg - configs);
  if (!rv)
    clib_memcpy_fast (cfg, &next, sizeof (next));
  else if (!old)
    pool_put (configs, cfg);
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
  pool_foreach (cfg, configs)
    {
      mihomo_xhttp_endpoint_t *ep = &cfg->endpoint;
      REPLY_MACRO_DETAILS4_END (VL_API_MIHOMO_VLESS_DETAILS, rp, context, ({
				  clib_memcpy_fast (rmp->name, cfg->name, sizeof (cfg->name));
				  ip4_address_encode (&ep->ip.ip4, rmp->server);
				  rmp->port = clib_net_to_host_u16 (ep->port);
				  clib_memcpy_fast (rmp->hostname, ep->hostname,
						    sizeof (ep->hostname));
				  clib_memcpy_fast (rmp->path, ep->path, sizeof (ep->path));
				  clib_memcpy_fast (rmp->uuid, cfg->uuid, sizeof (cfg->uuid));
				}));
    }
}

#include <mihomo_vless/mihomo_vless.api.c>

static clib_error_t *
vless_init (vlib_main_t *vm)
{
  io = mihomo_xhttp_get ();
  set_stream = vlib_get_plugin_symbol ("mihomo_session_plugin.so", "mihomo_session_set_stream");
  msg_id_base = setup_message_id_table ();
  /* The generated handler registration enables tracing unconditionally. */
  my_api_main->msg_data[msg_id_base + VL_API_MIHOMO_VLESS_ADD_DEL].trace_enable = 0;
  my_api_main->msg_data[msg_id_base + VL_API_MIHOMO_VLESS_DETAILS].trace_enable = 0;
  return 0;
}

VLIB_API_INIT_FUNCTION (vless_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Mihomo VLESS TCP over XHTTP",
};
