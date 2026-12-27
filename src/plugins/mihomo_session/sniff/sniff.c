/* SPDX-License-Identifier: Apache-2.0 */
#include <vnet/plugin/plugin.h>
#include <mihomo_session/pair.h>
#include <mihomo/policy/pattern.h>
#include <vlibapi/api.h>
#include <vlib/api/api.h>
#include <mihomo_session/sniff/sniff.h>
#include <mihomo_session/sniff/mihomo_sniff.api_enum.h>
#include <mihomo_session/sniff/mihomo_sniff.api_types.h>

#define REPLY_MSG_ID_BASE mihomo_session_main.sniff_msg_id_base
#include <vlibapi/api_helper_macros.h>

static vl_api_mihomo_sniff_config_t config;
static u8 *scratch;

enum
{
  SKIP_DOMAIN = 1,
  FORCE_DOMAIN,
  SKIP_DST,
  MAX_FILTERS = 128,
};

typedef vl_api_mihomo_sniff_filter_t filter_t;
/* Publish one list under the setter's API barrier. Domain indices avoid
   scanning unrelated filters on the SYN and on the final FIFO peek. */
static filter_t filters[MAX_FILTERS];
static u8 filter_count;
typedef struct
{
  u8 count;
  u8 indices[MAX_FILTERS];
} domain_filters_t;
static domain_filters_t force_domains, skip_domains;
static struct
{
  u32 base, mask;
} excluded[MAX_FILTERS];
static u8 excluded_count;

static bool
domain_match (const domain_filters_t *list, const char *name)
{
  for (u32 i = 0; i < list->count; i++)
    if (mihomo_pattern_matches (name, (const char *) filters[list->indices[i]].pattern))
      return true;
  return false;
}

enum
{
  SELECTED,
  HTTP_HIT,
  TLS_HIT,
  ALPN,
  OVERRIDE,
  TIMEOUT,
  MISS,
  LIMIT,
};

static vlib_simple_counter_main_t counters[] = {
  [SELECTED] = { .stat_segment_name = "/mihomo/sniff/selected" },
  [HTTP_HIT] = { .stat_segment_name = "/mihomo/sniff/http" },
  [TLS_HIT] = { .stat_segment_name = "/mihomo/sniff/tls" },
  [ALPN] = { .stat_segment_name = "/mihomo/sniff/alpn" },
  [OVERRIDE] = { .stat_segment_name = "/mihomo/sniff/override" },
  [TIMEOUT] = { .stat_segment_name = "/mihomo/sniff/timeout" },
  [MISS] = { .stat_segment_name = "/mihomo/sniff/miss" },
  [LIMIT] = { .stat_segment_name = "/mihomo/sniff/limit" },
};

static void
count (u32 index)
{
  vlib_increment_simple_counter (&counters[index], vlib_get_thread_index (), 0, 1);
}

static bool
matches (const vl_api_mihomo_sniff_protocol_t *proto, u16 port)
{
  for (u32 i = 0; i < proto->count; i++)
    if (port >= proto->ports[i].first && port <= proto->ports[i].last)
      return true;
  return false;
}

static bool
eligible (ip4_address_t dst, const char *name)
{
  /* Restoring a Fake-IP leaves a host and no real destination IP. */
  if (name)
    return domain_match (&force_domains, name);
  for (u32 i = 0; i < excluded_count; i++)
    if ((dst.as_u32 & excluded[i].mask) == excluded[i].base)
      return false;
  return true;
}

__clib_export bool
mihomo_sniff_enabled (u16 port, ip4_address_t dst, const char *name)
{
  return config.enable && (name || config.parse_pure_ip) &&
	 (matches (&config.http, port) || matches (&config.tls, port)) && eligible (dst, name);
}

bool
mihomo_sniff_start (mihomo_sniff_t *state, u16 port, ip4_address_t dst, const char *name)
{
  if (!config.enable || (!name && !config.parse_pure_ip))
    return false;
  state->http = matches (&config.http, port);
  state->tls = matches (&config.tls, port);
  if ((!state->http && !state->tls) || !eligible (dst, name))
    return false;
  state->override_http = config.http.override_destination;
  state->override_tls = config.tls.override_destination;
  state->limit = config.max_bytes;
  state->deadline = vlib_time_now (vlib_get_main ()) + .001 * config.timeout_ms;
  count (SELECTED);
  return true;
}

bool
mihomo_sniff_poll (mihomo_sniff_t *state, svm_fifo_t *fifo, bool fin, mihomo_sniff_result_t *meta)
{
  meta->host[0] = 0;
  meta->override_destination = false;
  meta->alpn_len = 0;
  svm_fifo_unset_event (fifo);
  if (vlib_time_now (vlib_get_main ()) >= state->deadline)
    {
      count (TIMEOUT);
      return true;
    }
  u32 size = clib_min (svm_fifo_max_dequeue_cons (fifo), state->limit);
  sniff_result_t result = SNIFF_MORE;
  if (size > state->seen)
    {
      u8 *data = scratch + vlib_get_thread_index () * MIHOMO_SNIFF_MAX;
      state->seen = size;
      result = svm_fifo_peek (fifo, 0, size, data) == size ? sniff_parse (state, meta, data, size) :
							     SNIFF_MISS;
    }
  if (result == SNIFF_MORE && !fin && size < state->limit)
    return false;
  if (result == SNIFF_MORE || result == SNIFF_MISS)
    {
      meta->host[0] = 0;
      count (result == SNIFF_MORE && size == state->limit ? LIMIT : MISS);
      return true;
    }
  if (domain_match (&skip_domains, meta->host))
    {
      meta->host[0] = 0;
      meta->alpn_len = 0;
      count (MISS);
      return true;
    }
  count (result == SNIFF_HTTP ? HTTP_HIT : TLS_HIT);
  if (meta->alpn_len)
    count (ALPN);
  meta->override_destination = result == SNIFF_HTTP ? state->override_http : state->override_tls;
  if (meta->override_destination)
    count (OVERRIDE);
  return true;
}

static bool
valid (const vl_api_mihomo_sniff_protocol_t *proto)
{
  if (proto->count > ARRAY_LEN (proto->ports))
    return false;
  for (u32 i = 0; i < proto->count; i++)
    if (!proto->ports[i].first || proto->ports[i].first > proto->ports[i].last)
      return false;
  return true;
}

static bool
valid_filter (const filter_t *row)
{
  static const filter_t empty;
  const vl_api_prefix_t *prefix = &row->prefix;
  if (row->kind == SKIP_DOMAIN || row->kind == FORCE_DOMAIN)
    return !memcmp (prefix, &empty.prefix, sizeof (*prefix)) && mihomo_pattern_valid (row->pattern);
  if (row->kind != SKIP_DST || prefix->address.af > ADDRESS_IP6 ||
      memcmp (row->pattern, empty.pattern, sizeof (row->pattern)))
    return false;
  u32 width = prefix->address.af == ADDRESS_IP4 ? 32 : 128;
  if (prefix->len > width)
    return false;
  const u8 *bytes = (const u8 *) &prefix->address.un;
  for (u32 bit = prefix->len; bit < width; bit++)
    if (bytes[bit / 8] & (0x80 >> (bit % 8)))
      return false;
  return true;
}

static void
replace_filters (const vl_api_mihomo_sniff_set_t *mp)
{
  filter_count = mp->count;
  clib_memcpy_fast (filters, mp->filters, filter_count * sizeof (*filters));
  force_domains.count = skip_domains.count = excluded_count = 0;
  for (u32 i = 0; i < filter_count; i++)
    {
      const filter_t *row = &filters[i];
      if (row->kind == FORCE_DOMAIN)
	force_domains.indices[force_domains.count++] = i;
      else if (row->kind == SKIP_DOMAIN)
	skip_domains.indices[skip_domains.count++] = i;
      else if (row->prefix.address.af == ADDRESS_IP4)
	{
	  u8 len = row->prefix.len;
	  clib_memcpy_fast (&excluded[excluded_count].base, row->prefix.address.un.ip4, 4);
	  excluded[excluded_count++].mask = len ? clib_host_to_net_u32 (~0u << (32 - len)) : 0;
	}
    }
}

static void
vl_api_mihomo_sniff_set_t_handler (vl_api_mihomo_sniff_set_t *mp)
{
  vl_api_mihomo_sniff_set_reply_t *rmp;
  const vl_api_mihomo_sniff_config_t *next = &mp->config;
  int rv = 0;
  if (!valid (&next->http) || !valid (&next->tls) || next->timeout_ms > 5000 ||
      next->max_bytes > MIHOMO_SNIFF_MAX ||
      (next->enable && (!next->timeout_ms || !next->max_bytes)))
    rv = VNET_API_ERROR_INVALID_VALUE;
  else if (mp->count > MAX_FILTERS)
    rv = VNET_API_ERROR_LIMIT_EXCEEDED;
  else if (!next->enable && mp->count)
    rv = VNET_API_ERROR_INVALID_VALUE;
  for (u32 i = 0; !rv && i < mp->count; i++)
    if (!valid_filter (&mp->filters[i]))
      rv = VNET_API_ERROR_INVALID_VALUE;
  if (!rv && next->enable && mihomo_session_main.sniff_prepare)
    rv = mihomo_session_main.sniff_prepare ();
  if (!rv)
    {
      if (next->enable && !scratch)
	vec_validate_aligned (scratch, vlib_get_n_threads () * MIHOMO_SNIFF_MAX - 1,
			      CLIB_CACHE_LINE_BYTES);
      replace_filters (mp);
      config = *next;
    }
  REPLY_MACRO_END (VL_API_MIHOMO_SNIFF_SET_REPLY);
}

static void
vl_api_mihomo_sniff_dump_t_handler (vl_api_mihomo_sniff_dump_t *mp)
{
  vl_api_registration_t *rp = vl_api_client_index_to_registration (mp->client_index);
  vl_api_mihomo_sniff_details_t *rmp;
  u32 context = mp->context;
  if (rp)
    REPLY_MACRO_DETAILS5_END (
      VL_API_MIHOMO_SNIFF_DETAILS, filter_count * sizeof (*filters), rp, context, ({
	rmp->config = config;
	rmp->count = filter_count;
	if (rmp->count)
	  clib_memcpy_fast (rmp->filters, filters, rmp->count * sizeof (*filters));
      }));
}

#include <mihomo_session/sniff/mihomo_sniff.api.c>

static clib_error_t *
sniff_api_init (vlib_main_t *vm)
{
  mihomo_session_main.sniff_msg_id_base = setup_message_id_table ();
  vl_api_set_msg_thread_safe (vlibapi_get_main (),
			      mihomo_session_main.sniff_msg_id_base + VL_API_MIHOMO_SNIFF_DUMP, 1);
  return 0;
}

VLIB_API_INIT_FUNCTION (sniff_api_init);

static clib_error_t *
sniff_stats_init (vlib_main_t *vm)
{
  for (u32 i = 0; i < ARRAY_LEN (counters); i++)
    vlib_validate_simple_counter (&counters[i], 0);
  return 0;
}

VLIB_MAIN_LOOP_ENTER_FUNCTION (sniff_stats_init);
