/* SPDX-License-Identifier: Apache-2.0 */
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <mihomo_ss/ss.h>
#include <vlibapi/api.h>
#include <vlib/api/api.h>
#include <vnet/ip/ip_types_api.h>
#include <mihomo_ss/mihomo_ss.api_enum.h>
#include <mihomo_ss/mihomo_ss.api_types.h>

#define REPLY_MSG_ID_BASE ss_main.msg_id_base
#include <vlibapi/api_helper_macros.h>

#include <sodium/core.h>
#include <sodium/utils.h>

ss_main_t ss_main;
static void
endpoint (u32 config, ip4_address_t *ip, u16 *port)
{
  const ss_config_t *cfg = ss_config (config);
  *ip = cfg->server;
  *port = cfg->port;
}

static bool
require_dialer (u32 config)
{
  return ss_config (config)->require_dialer;
}

static const mihomo_stream_vft_t vft = {
  .endpoint = endpoint, .require_dialer = require_dialer, .tcp = &ss_tcp, .datagram = &ss_datagram
};

static int
initialize (u8 cipher)
{
  if (!ss_main.set_stream || !session_main_is_enabled ())
    return VNET_API_ERROR_FEATURE_DISABLED;
  u32 n = vlib_get_n_threads () * PAIRS_PER_WORKER + 1;
  int rv = ss_crypto_init (cipher, n);
  if (rv)
    return rv;
  if (!ss_main.config_by_name.hash)
    {
      mhash_init_c_string (&ss_main.config_by_name, sizeof (uword));
      ss_tcp_init (n);
      ss_udp_init (n);
    }
  return 0;
}

/* UDP header and identity keys are constant for the outbound. VNET owns
   the per-thread engine state. Publish the whole set with the config. */
static void
free_udp_keys (ss_udp_keys_t *keys)
{
  for (u32 i = 0; i < ARRAY_LEN (keys->ctx); i++)
    if (keys->ctx[i])
      vnet_crypto_ctx_destroy (vlib_get_main (), keys->ctx[i]);
  *keys = (ss_udp_keys_t){};
}

static int
prepare_udp_keys (const ss_config_t *cfg, ss_udp_keys_t *keys)
{
  if (!cfg->udp || cfg->cipher == SS_CHACHA)
    return 0;
  vnet_crypto_alg_t alg =
    cfg->cipher == SS_AES128 ? VNET_CRYPTO_ALG_AES_128_CBC : VNET_CRYPTO_ALG_AES_256_CBC;
  for (u32 i = 0; i < cfg->key_count; i++)
    {
      keys->ctx[i] = vnet_crypto_ctx_create (alg);
      if (!vnet_crypto_ctx_set_cipher_key (keys->ctx[i], ss_key (cfg, i), cfg->key_len))
	{
	  free_udp_keys (keys);
	  return VNET_API_ERROR_INIT_FAILED;
	}
    }
  return 0;
}

static int
configure (ss_config_t *next, bool is_add, bool *matches, u8 *key, vl_api_ip4_address_t server,
	   u16 port, u8 cipher, bool udp, u8 key_count, u8 *keys, bool required)
{
  const char *name = (const char *) key;
  u32 n = strnlen (name, sizeof (next->name));
  if (!n || n == sizeof (next->name))
    return VNET_API_ERROR_INVALID_VALUE;
  for (u32 i = n + 1; i < sizeof (next->name); i++)
    if (key[i])
      return VNET_API_ERROR_INVALID_VALUE;
  uword *index = ss_main.configs ? mhash_get (&ss_main.config_by_name, key) : 0;
  ss_config_t *old = index ? pool_elt_at_index (ss_main.configs, *index) : 0;
  if (!is_add)
    {
      if (!old)
	return 0;
      int rv = ss_main.set_stream (name, 0, old - ss_main.configs);
      if (!rv)
	{
	  free_udp_keys (&ss_main.udp_keys[old - ss_main.configs]);
	  explicit_bzero (old, sizeof (*old));
	  mhash_unset (&ss_main.config_by_name, key, 0);
	  pool_put (ss_main.configs, old);
	}
      return rv;
    }
  ip4_address_decode (server, &next->server);
  if (!next->server.as_u32 || ip4_address_is_multicast (&next->server) ||
      ip4_address_is_global_broadcast (&next->server) || !port || cipher < SS_AES128 ||
      cipher >= SS_N_CIPHERS || !key_count || key_count > 8 ||
      (cipher == SS_CHACHA && key_count != 1))
    return VNET_API_ERROR_INVALID_VALUE;
  next->port = clib_host_to_net_u16 (port);
  next->cipher = cipher;
  next->udp = udp;
  next->require_dialer = required;
  next->key_len = cipher == SS_AES128 ? 16 : 32;
  next->key_count = key_count;
  clib_memcpy_fast (next->name, key, n);
  u32 bytes = next->key_len * key_count;
  clib_memcpy_fast (next->keys, keys, bytes);
  bool equal = old && old->server.as_u32 == next->server.as_u32 && old->port == next->port &&
	       old->cipher == cipher && old->udp == udp && old->require_dialer == required &&
	       old->key_count == key_count && sodium_memcmp (old->keys, keys, bytes) == 0;
  if (matches)
    *matches = equal;
  if (matches || equal)
    return 0;
  int rv = initialize (cipher);
  if (rv)
    return rv;
  ss_udp_keys_t prepared = {};
  rv = prepare_udp_keys (next, &prepared);
  if (rv)
    return rv;
  ss_hash_keys (next);
  ss_config_t *cfg = old;
  if (!cfg)
    pool_get_aligned (ss_main.configs, cfg, CLIB_CACHE_LINE_BYTES);
  u32 ci = cfg - ss_main.configs;
  rv = ss_main.set_stream (name, &vft, ci);
  if (rv)
    {
      free_udp_keys (&prepared);
      if (!old)
	pool_put (ss_main.configs, cfg);
      return rv;
    }
  vec_validate (ss_main.udp_keys, ci);
  free_udp_keys (&ss_main.udp_keys[ci]);
  ss_main.udp_keys[ci] = prepared;
  *cfg = *next;
  if (!old)
    mhash_set (&ss_main.config_by_name, key, ci, 0);
  return 0;
}

static void
vl_api_mihomo_ss_add_del_t_handler (vl_api_mihomo_ss_add_del_t *mp)
{
  vl_api_mihomo_ss_add_del_reply_t *rmp;
  ss_config_t next = {};
  int rv = configure (&next, mp->is_add, 0, mp->name, mp->server, mp->port, mp->cipher, mp->udp,
		      mp->key_count, mp->keys, mp->require_dialer);
  explicit_bzero (&next, sizeof (next));
  explicit_bzero (mp->keys, sizeof (mp->keys));
  REPLY_MACRO_END (VL_API_MIHOMO_SS_ADD_DEL_REPLY);
}

static void
vl_api_mihomo_ss_matches_t_handler (vl_api_mihomo_ss_matches_t *mp)
{
  vl_api_mihomo_ss_matches_reply_t *rmp;
  ss_config_t next = {};
  bool matches = false;
  int rv = configure (&next, true, &matches, mp->name, mp->server, mp->port, mp->cipher, mp->udp,
		      mp->key_count, mp->keys, mp->require_dialer);
  explicit_bzero (&next, sizeof (next));
  explicit_bzero (mp->keys, sizeof (mp->keys));
  REPLY_MACRO2_END (VL_API_MIHOMO_SS_MATCHES_REPLY, ({ rmp->matches = matches; }));
}

static void
vl_api_mihomo_ss_dump_t_handler (vl_api_mihomo_ss_dump_t *mp)
{
  vl_api_registration_t *rp = vl_api_client_index_to_registration (mp->client_index);
  vl_api_mihomo_ss_details_t *rmp;
  u32 context = mp->context;
  ss_config_t *cfg;
  if (!rp)
    return;
  pool_foreach (cfg, ss_main.configs)
    {
      REPLY_MACRO_DETAILS4_END (VL_API_MIHOMO_SS_DETAILS, rp, context, ({
				  clib_memcpy_fast (rmp->name, cfg->name, sizeof (cfg->name));
				  ip4_address_encode (&cfg->server, rmp->server);
				  rmp->port = clib_net_to_host_u16 (cfg->port);
				  rmp->cipher = cfg->cipher;
				  rmp->udp = cfg->udp;
				  rmp->require_dialer = cfg->require_dialer;
				}));
    }
}

#include <mihomo_ss/mihomo_ss.api.c>

static clib_error_t *
ss_init (vlib_main_t *vm)
{
  if (sodium_init () < 0)
    return clib_error_return (0, "mihomo_ss: libsodium initialization failed");
  ss_main.set_stream =
    vlib_get_plugin_symbol ("mihomo_session_plugin.so", "mihomo_session_set_stream");
  ss_main.target_domain =
    vlib_get_plugin_symbol ("mihomo_session_plugin.so", "mihomo_session_final_domain");
  return 0;
}

VLIB_INIT_FUNCTION (ss_init);

static clib_error_t *
ss_api_init (vlib_main_t *vm)
{
  ss_main.msg_id_base = setup_message_id_table ();
  vl_api_set_msg_thread_safe (vlibapi_get_main (), ss_main.msg_id_base + VL_API_MIHOMO_SS_MATCHES,
			      1);
  vl_api_set_msg_thread_safe (vlibapi_get_main (), ss_main.msg_id_base + VL_API_MIHOMO_SS_DUMP, 1);
  my_api_main->msg_data[ss_main.msg_id_base + VL_API_MIHOMO_SS_ADD_DEL].trace_enable = 0;
  my_api_main->msg_data[ss_main.msg_id_base + VL_API_MIHOMO_SS_MATCHES].trace_enable = 0;
  return 0;
}

VLIB_API_INIT_FUNCTION (ss_api_init);
VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Mihomo Shadowsocks 2022 TCP and UDP",
};
