/* SPDX-License-Identifier: Apache-2.0 */
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <mihomo_snell/snell.h>
#include <vlibapi/api.h>
#include <vlib/api/api.h>
#include <vnet/ip/ip_types_api.h>
#include <mihomo_snell/mihomo_snell.api_enum.h>
#include <mihomo_snell/mihomo_snell.api_types.h>

#define REPLY_MSG_ID_BASE snell_main.msg_id_base
#include <vlibapi/api_helper_macros.h>

snell_main_t snell_main = {
  .counters = {
    [SNELL_OPENED] = { .stat_segment_name = "/mihomo/snell/opened" },
    [SNELL_CLOSED] = { .stat_segment_name = "/mihomo/snell/closed" },
    [SNELL_READY] = { .stat_segment_name = "/mihomo/snell/ready" },
    [SNELL_ERRORS] = { .stat_segment_name = "/mihomo/snell/errors" },
    [SNELL_TX] = { .stat_segment_name = "/mihomo/snell/tx-packets" },
    [SNELL_RX] = { .stat_segment_name = "/mihomo/snell/rx-packets" },
    [SNELL_BLOCKED] = { .stat_segment_name = "/mihomo/snell/blocked" },
    [SNELL_DROPPED] = { .stat_segment_name = "/mihomo/snell/dropped" },
  },
};

static void
endpoint (u32 config, ip4_address_t *ip, u16 *port)
{
  const snell_config_t *cfg = pool_elt_at_index (snell_main.configs, config);
  *ip = cfg->server;
  *port = cfg->port;
}

static bool
require_dialer (u32 config)
{
  return pool_elt_at_index (snell_main.configs, config)->require_dialer;
}

static void
prepare (u32 config, u32 id, session_endpoint_cfg_t *ep, const ip4_address_t *src, u16 sport,
	 const ip4_address_t *dst, u16 dport)
{
  snell_flow_t *f = &snell_main.flows[id];
  f->config_index = config;
  f->client = *src;
  f->target = *dst;
  f->sport = sport;
  f->dport = dport;
  endpoint (config, &ep->ip.ip4, &ep->port);
  snell_count (SNELL_OPENED);
}

static bool
release (u32 id)
{
  snell_flow_t *f = &snell_main.flows[id];
  if (f->config_index == ~0u)
    return true;
  if (!snell_cancel (id))
    return false;
  vec_free (f->buffer);
  vnet_crypto_ctx_t *tx = f->tx_ctx, *rx = f->rx_ctx;
  if (tx->cipher_key_sz)
    vnet_crypto_ctx_set_cipher_key (tx, 0, 0);
  if (rx->cipher_key_sz)
    vnet_crypto_ctx_set_cipher_key (rx, 0, 0);
  *f = (snell_flow_t){ .tx_ctx = tx, .rx_ctx = rx, .config_index = ~0u };
  snell_count (SNELL_CLOSED);
  return true;
}

static int
service (u32 id, session_t *s, const u8 *payload, u32 size, bool *activity)
{
  mihomo_io_t io = { .rx_fifo = s->rx_fifo,
		     .tx_fifo = s->tx_fifo,
		     .handle = s->handle,
		     .thread_index = s->thread_index };
  return snell_tunnel (id, &io, payload, size, activity);
}

static const mihomo_dgram_vft_t datagram = {
  .prepare = prepare,
  .service = service,
  .tunnel = snell_tunnel,
  .release = release,
};
static const mihomo_stream_vft_t vft = { .datagram = &datagram,
					 .endpoint = endpoint,
					 .require_dialer = require_dialer };

static int
initialize (void)
{
  if (!snell_main.set_stream || !snell_main.wake_pair || !session_main_is_enabled ())
    return VNET_API_ERROR_FEATURE_DISABLED;
  if (snell_main.flows)
    return 0;
  vnet_crypto_ctx_t *probe = vnet_crypto_ctx_create (VNET_CRYPTO_ALG_AES_128_GCM);
  bool supported = probe->handlers[VNET_CRYPTO_OP_TYPE_ENCRYPT][VNET_CRYPTO_HANDLER_TYPE_SIMPLE] &&
		   probe->handlers[VNET_CRYPTO_OP_TYPE_DECRYPT][VNET_CRYPTO_HANDLER_TYPE_SIMPLE];
  vnet_crypto_ctx_destroy (vlib_get_main (), probe);
  if (!supported)
    return VNET_API_ERROR_INIT_FAILED;
  u32 workers = vlib_get_n_threads ();
  vec_validate_aligned (snell_main.flows, workers * PAIRS_PER_WORKER, CLIB_CACHE_LINE_BYTES);
  mhash_init_c_string (&snell_main.config_by_name, sizeof (uword));
  snell_kdf_init ();
  /* Reserve crypto contexts under the configuration barrier, outside IO. */
  for (u32 i = 1; i < vec_len (snell_main.flows); i++)
    {
      snell_main.flows[i].config_index = ~0u;
      snell_main.flows[i].tx_ctx = vnet_crypto_ctx_create (VNET_CRYPTO_ALG_AES_128_GCM);
      snell_main.flows[i].rx_ctx = vnet_crypto_ctx_create (VNET_CRYPTO_ALG_AES_128_GCM);
    }
  vec_validate_aligned (snell_main.workers, workers - 1, CLIB_CACHE_LINE_BYTES);
  for (u32 i = 0; i < ARRAY_LEN (snell_main.counters); i++)
    vlib_validate_simple_counter (&snell_main.counters[i], 0);
  return 0;
}

static int
configure (snell_config_t *next, bool is_add, bool *matches, u8 *key, vl_api_ip4_address_t server,
	   u16 port, u8 mode, u8 psk_len, u8 *psk, u8 userkey_len, u8 *userkey)
{
  const char *name = (const char *) key;
  u32 n = strnlen (name, sizeof (next->name));
  if (!n || n == sizeof (next->name))
    return VNET_API_ERROR_INVALID_VALUE;
  for (u32 i = n + 1; i < sizeof (next->name); i++)
    if (key[i])
      return VNET_API_ERROR_INVALID_VALUE;
  uword *index = snell_main.flows ? mhash_get (&snell_main.config_by_name, key) : 0;
  snell_config_t *old = index ? pool_elt_at_index (snell_main.configs, *index) : 0;
  if (!is_add)
    {
      if (!old)
	return 0;
      int rv = snell_main.set_stream (name, 0, old - snell_main.configs);
      if (!rv)
	{
	  explicit_bzero (old, sizeof (*old));
	  mhash_unset (&snell_main.config_by_name, key, 0);
	  pool_put (snell_main.configs, old);
	}
      return rv;
    }
  ip4_address_decode (server, &next->server);
  if (!next->server.as_u32 || ip4_address_is_multicast (&next->server) ||
      ip4_address_is_global_broadcast (&next->server) || !port || mode > 1 || psk_len < 12)
    return VNET_API_ERROR_INVALID_VALUE;
  next->port = clib_host_to_net_u16 (port);
  next->mode = mode;
  next->psk_len = psk_len;
  next->userkey_len = userkey_len;
  clib_memcpy_fast (next->name, key, n);
  clib_memcpy_fast (next->psk, psk, next->psk_len);
  clib_memcpy_fast (next->userkey, userkey, next->userkey_len);
  bool equal = old && old->server.as_u32 == next->server.as_u32 && old->port == next->port &&
	       old->require_dialer == next->require_dialer && old->mode == next->mode &&
	       old->psk_len == next->psk_len && old->userkey_len == next->userkey_len &&
	       !memcmp (old->psk, next->psk, next->psk_len) &&
	       !memcmp (old->userkey, next->userkey, next->userkey_len);
  if (matches)
    *matches = equal;
  if (matches || equal)
    return 0;
  int rv = initialize ();
  if (rv)
    return rv;
  if (snell_profile_init (&next->profile, next->psk, next->psk_len, next->mode))
    return VNET_API_ERROR_INIT_FAILED;
  snell_config_t *cfg = old;
  if (!cfg)
    pool_get_aligned (snell_main.configs, cfg, CLIB_CACHE_LINE_BYTES);
  rv = snell_main.set_stream (name, &vft, cfg - snell_main.configs);
  if (!rv)
    *cfg = *next;
  else if (!old)
    pool_put (snell_main.configs, cfg);
  if (!rv && !old)
    mhash_set (&snell_main.config_by_name, key, cfg - snell_main.configs, 0);
  return rv;
}

static void
vl_api_mihomo_snell_add_del_t_handler (vl_api_mihomo_snell_add_del_t *mp)
{
  vl_api_mihomo_snell_add_del_reply_t *rmp;
  snell_config_t next = { .require_dialer = mp->require_dialer };
  int rv = configure (&next, mp->is_add, 0, mp->name, mp->server, mp->port, mp->mode, mp->psk_len,
		      mp->psk, mp->userkey_len, mp->userkey);
  explicit_bzero (&next, sizeof (next));
  explicit_bzero (mp->psk, sizeof (mp->psk));
  explicit_bzero (mp->userkey, sizeof (mp->userkey));
  REPLY_MACRO_END (VL_API_MIHOMO_SNELL_ADD_DEL_REPLY);
}

static void
vl_api_mihomo_snell_matches_t_handler (vl_api_mihomo_snell_matches_t *mp)
{
  vl_api_mihomo_snell_matches_reply_t *rmp;
  snell_config_t next = { .require_dialer = mp->require_dialer };
  bool matches = false;
  int rv = configure (&next, true, &matches, mp->name, mp->server, mp->port, mp->mode, mp->psk_len,
		      mp->psk, mp->userkey_len, mp->userkey);
  explicit_bzero (&next, sizeof (next));
  explicit_bzero (mp->psk, sizeof (mp->psk));
  explicit_bzero (mp->userkey, sizeof (mp->userkey));
  REPLY_MACRO2_END (VL_API_MIHOMO_SNELL_MATCHES_REPLY, ({ rmp->matches = matches; }));
}

static void
vl_api_mihomo_snell_dump_t_handler (vl_api_mihomo_snell_dump_t *mp)
{
  vl_api_registration_t *rp = vl_api_client_index_to_registration (mp->client_index);
  vl_api_mihomo_snell_details_t *rmp;
  u32 context = mp->context;
  snell_config_t *cfg;
  if (!rp)
    return;
  pool_foreach (cfg, snell_main.configs)
    {
      REPLY_MACRO_DETAILS4_END (VL_API_MIHOMO_SNELL_DETAILS, rp, context, ({
				  clib_memcpy_fast (rmp->name, cfg->name, sizeof (cfg->name));
				  ip4_address_encode (&cfg->server, rmp->server);
				  rmp->port = clib_net_to_host_u16 (cfg->port);
				  rmp->mode = cfg->mode;
				  rmp->require_dialer = cfg->require_dialer;
				}));
    }
}

#include <mihomo_snell/mihomo_snell.api.c>

static clib_error_t *
snell_init (vlib_main_t *vm)
{
  snell_main.set_stream =
    vlib_get_plugin_symbol ("mihomo_session_plugin.so", "mihomo_session_set_stream");
  snell_main.wake_pair =
    vlib_get_plugin_symbol ("mihomo_session_plugin.so", "mihomo_session_wake_pair");
  snell_main.ip4_lookup = vlib_get_node_by_name (vm, (u8 *) "ip4-lookup")->index;
  return 0;
}

VLIB_INIT_FUNCTION (snell_init);

static clib_error_t *
snell_api_init (vlib_main_t *vm)
{
  snell_main.msg_id_base = setup_message_id_table ();
  vl_api_set_msg_thread_safe (vlibapi_get_main (),
			      snell_main.msg_id_base + VL_API_MIHOMO_SNELL_MATCHES, 1);
  vl_api_set_msg_thread_safe (vlibapi_get_main (),
			      snell_main.msg_id_base + VL_API_MIHOMO_SNELL_DUMP, 1);
  my_api_main->msg_data[snell_main.msg_id_base + VL_API_MIHOMO_SNELL_ADD_DEL].trace_enable = 0;
  my_api_main->msg_data[snell_main.msg_id_base + VL_API_MIHOMO_SNELL_MATCHES].trace_enable = 0;
  return 0;
}

VLIB_API_INIT_FUNCTION (snell_api_init);
VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Mihomo Snell v6 UDP",
};
