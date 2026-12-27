/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <vnet/session/session.h>
#include <mihomo_session/pair.h>
#include <mihomo_snell/profile.h>
#include <vnet/crypto/crypto.h>

typedef struct
{
  snell_profile_t profile;
  ip4_address_t server;
  u16 port;
  u8 mode, psk_len, userkey_len;
  u8 name[128], psk[255], userkey[255];
} snell_config_t;

typedef struct
{
  vnet_crypto_ctx_t *ctx;
  u32 seq;
  u8 nonce[12];
} snell_direction_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  snell_direction_t tx, rx;
  u8 *buffer;
  u32 config;
  ip4_address_t client, target;
  u16 sport, dport;
  u16 padding, payload;
  u32 received;
  enum
  {
    TX_KEY,
    HELLO,
    SALT,
    RX_KEY,
    REPLY,
    READY
  } state;
  u32 job;
  mihomo_wake_fn *wake;
  u8 salt[16];
} snell_flow_t;

enum
{
  SNELL_OPENED,
  SNELL_CLOSED,
  SNELL_READY,
  SNELL_ERRORS,
  SNELL_TX,
  SNELL_RX,
  SNELL_BLOCKED,
  SNELL_DROPPED
};

extern snell_config_t *snell_configs;
extern snell_flow_t *snell_flows;
extern vlib_simple_counter_main_t snell_counters[];
extern u32 snell_ip4_lookup;
extern u8 **snell_scratch;

static inline void
snell_count (u32 index)
{
  vlib_increment_simple_counter (&snell_counters[index], vlib_get_thread_index (), 0, 1);
}

void snell_kdf_init (void);
int snell_submit (snell_flow_t *f, const snell_config_t *cfg, const u8 *salt);
int snell_collect (snell_flow_t *f, vnet_crypto_ctx_t *ctx);
void snell_cancel (snell_flow_t *f);
int snell_service (u32 id, session_t *s, const u8 *payload, u32 size, bool *activity);
