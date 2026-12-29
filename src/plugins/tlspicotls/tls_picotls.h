#ifndef __included_tls_picotls_h__
#define __included_tls_picotls_h__

#include <tlspicotls/pico_vpp_crypto.h>
#include <picotls/openssl.h>
#include <vnet/plugin/plugin.h>
#include <vnet/tls/tls.h>
#include <vpp/app/version.h>
#include <vppinfra/tw_timer_2t_1w_2048sl.h>

#define TLSP_MIN_ENQ_SPACE (1 << 16)

typedef struct
{
  ptls_cipher_suite_t *suites[ARRAY_LEN (ptls_vpp_crypto_cipher_suites)];
  ptls_key_exchange_algorithm_t *groups[5];
} picotls_profile_t;

typedef struct
{
  X509_STORE *store;
  u8 *ca_chain;
  u8 *crl;
} picotls_ca_cache_t;

typedef struct
{
  ptls_context_t ptls;
  picotls_profile_t profile;
  ptls_verify_certificate_t verify;
  struct picotls_identity_ *identity;
} picotls_config_t;

typedef struct
{
  picotls_config_t cfg;
  const char *group;
  ptls_handshake_properties_t properties;
  ptls_iovec_t protocols[STRUCT_SIZE_OF (transport_endpt_crypto_cfg_t, alpn_protos)];
} picotls_client_t;

typedef struct
{
  tw_timer_wheel_2t_1w_2048sl_t wheel;
  u32 active;
  bool registered;
} picotls_timers_t;

typedef struct
{
  picotls_config_t cfg;
  u8 *alpn_list;
  u32 refs;
  bool stopped;
} picotls_server_t;

typedef struct tls_ctx_picotls_
{
  tls_ctx_t ctx;
  u32 ptls_ctx_idx;
  u32 timer_handle;
  ptls_t *tls;
  picotls_client_t *client;
  picotls_server_t *server;
  /* Verification state belongs to the connection, even for a shared listener. */
  ptls_openssl_verify_certificate_t verifier;
  int (*verify_sign) (void *, uint16_t, ptls_iovec_t, ptls_iovec_t);
  void *verify_data;
  const char *signature;
  X509 *peer_cert;
  STACK_OF (X509) * peer_chain;
  ptls_buffer_t hs_output;
  size_t hs_offset;
  u8 *rx_content;
  u32 rx_offset;
  bool timer_expired;
  bool close_sent;
} picotls_ctx_t;

typedef struct picotls_main_
{
  picotls_ctx_t ***ctx_pool;
  picotls_timers_t *timers;
  u8 **tx_bufs;
  u8 **rx_bufs;
  /* Plaintext gathered from multiple app TX chunks before encryption. */
  u8 **app_bufs;
  crypto_engine_type_t certkey_engine;
  picotls_ca_cache_t *ca_cache;
  X509_STORE *ca_store;
  clib_rwlock_t ca_lock;
} picotls_main_t;

extern picotls_main_t picotls_main;

#endif /* __included_tls_picotls_h__ */
