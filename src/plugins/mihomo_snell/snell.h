/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <vnet/session/session.h>
#include <mihomo_session/pair.h>
#include <mihomo_snell/profile.h>
#include <vnet/crypto/crypto.h>
#include <vppinfra/mhash.h>

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  snell_profile_t profile;
  ip4_address_t server;
  u16 port;
  u8 mode, psk_len, userkey_len;
  bool require_dialer;
  u8 name[128], psk[255], userkey[255];
} snell_config_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  vnet_crypto_ctx_t *tx_ctx, *rx_ctx;
  u8 tx_nonce[12], rx_nonce[12];
  u32 config_index;
  ip4_address_t client, target;
  u16 sport, dport;
  u16 padding, payload;
  enum
  {
    TX_KEY,
    HELLO,
    SALT,
    RX_KEY,
    REPLY,
    READY
  } __clib_packed state;
  bool partial;

  /* Handshake and split records only. */
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline1);
  u8 *buffer;
  u32 received;
  clib_thread_index_t thread_index;
  u16 kdf_state;
  u8 salt[16];
  u8 key[32];
} snell_flow_t;

STATIC_ASSERT_OFFSET_OF (snell_flow_t, cacheline1, CLIB_CACHE_LINE_BYTES);
STATIC_ASSERT_OFFSET_OF (snell_flow_t, key, CLIB_CACHE_LINE_BYTES + 32);
STATIC_ASSERT_SIZEOF (snell_flow_t, 2 * CLIB_CACHE_LINE_BYTES);

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u8 *scratch;
} snell_worker_t;

STATIC_ASSERT_SIZEOF (snell_worker_t, CLIB_CACHE_LINE_BYTES);

enum
{
  SNELL_OPENED,
  SNELL_CLOSED,
  SNELL_READY,
  SNELL_ERRORS,
  SNELL_TX,
  SNELL_RX,
  SNELL_BLOCKED,
  SNELL_DROPPED,
  SNELL_N_COUNTERS,
};

typedef struct
{
  snell_config_t *configs;
  snell_flow_t *flows;
  snell_worker_t *workers;
  mihomo_wake_fn *wake_pair;
  mihomo_session_stream_fn *set_stream;
  u32 ip4_lookup;
  u16 msg_id_base;
  mhash_t config_by_name;
  vlib_simple_counter_main_t counters[SNELL_N_COUNTERS];
} snell_main_t;

extern snell_main_t snell_main;

static inline void
snell_count (u32 index)
{
  vlib_increment_simple_counter (&snell_main.counters[index], vlib_get_thread_index (), 0, 1);
}

void snell_kdf_init (void);
int snell_derive_key (u32 pair_index);
bool snell_cancel (u32 pair_index);
int snell_tunnel (u32 id, mihomo_io_t *s, const u8 *payload, u32 size, bool *activity);
