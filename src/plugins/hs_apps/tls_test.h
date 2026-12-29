/* SPDX-License-Identifier: Apache-2.0 */

#ifndef included_hs_apps_tls_test_h
#define included_hs_apps_tls_test_h

#include <vnet/session/transport_types.h>

#define TLS_TEST_ALPN_SLOTS ARRAY_LEN (((transport_endpt_crypto_cfg_t *) 0)->alpn_protos)
typedef u8 tls_test_alpn_t[TLS_TEST_ALPN_SLOTS];

static inline bool
tls_test_set_alpn (tls_test_alpn_t protos, u32 slot, u32 proto)
{
  if (!slot || slot > TLS_TEST_ALPN_SLOTS || protos[slot - 1] || !proto ||
      proto >= ARRAY_LEN (tls_alpn_proto_ids))
    return false;
  for (u32 i = 0; i < TLS_TEST_ALPN_SLOTS; i++)
    if (protos[i] == proto)
      return false;
  protos[slot - 1] = proto;
  return true;
}

static inline bool
tls_test_alpn_is_contiguous (tls_test_alpn_t protos)
{
  for (u32 i = 1; i < TLS_TEST_ALPN_SLOTS; i++)
    if (protos[i] && !protos[i - 1])
      return false;
  return true;
}

#endif
