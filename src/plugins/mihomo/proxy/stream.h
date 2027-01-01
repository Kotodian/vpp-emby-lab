/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <vnet/session/session.h>
#include <vnet/session/application_interface.h>

typedef struct
{
  u32 binding, protocol;
  ip4_address_t peer;
} mihomo_stream_route_t;

int mihomo_stream_route (u32 index, mihomo_stream_route_t *route);
void mihomo_stream_ref (u32 index, bool acquire);

static inline void
mihomo_stream_endpoint (session_endpoint_cfg_t *sep, ip4_address_t address, u16 port,
			transport_proto_t protocol, u32 deadline)
{
  sep->is_ip4 = 1;
  sep->ip.ip4 = address;
  sep->port = port;
  sep->transport_proto = protocol;
  transport_endpt_ext_cfg_t *ext =
    session_endpoint_add_ext_cfg (sep, TRANSPORT_ENDPT_EXT_CFG_CONNECT_DEADLINE, sizeof (u32));
  ext->opaque = deadline;
}

static inline void
mihomo_stream_tls (session_endpoint_cfg_t *sep, const char *hostname, u8 alpn, u8 fallback)
{
  sep->flags |= SESSION_ENDPT_CFG_F_SECURE;
  transport_endpt_ext_cfg_t *ext = session_endpoint_add_ext_cfg (
    sep, TRANSPORT_ENDPT_EXT_CFG_CRYPTO, sizeof (transport_endpt_crypto_cfg_t));
  transport_endpt_crypto_cfg_t *c = &ext->crypto;
  c->crypto_engine = CRYPTO_ENGINE_PICOTLS;
  c->tls_profile_index = ~0;
  c->verify_cfg = TLS_VERIFY_F_PEER | TLS_VERIFY_F_HOSTNAME | TLS_VERIFY_F_HOSTNAME_STRICT;
  c->alpn_protos[0] = alpn;
  c->alpn_protos[1] = fallback;
  clib_memcpy_fast (c->hostname, hostname, strlen (hostname) + 1);
}

/* Append last. The proxy target can differ from the TLS validation name.
   The transport copies it before the synchronous connect returns. */
static inline void
mihomo_stream_lower (session_endpoint_cfg_t *sep, const mihomo_stream_route_t *route, u32 flags,
		     const char *target)
{
  if (!route->binding)
    return;
  u32 name_len = target ? strlen (target) + 1 : 0;
  transport_endpt_ext_cfg_t *ext = session_endpoint_add_ext_cfg (
    sep, TRANSPORT_ENDPT_EXT_CFG_STREAM, sizeof (transport_endpt_stream_cfg_t) + name_len);
  ext->stream.protocol = route->protocol;
  ext->stream.context = route->binding;
  ext->stream.flags = flags;
  if (name_len)
    clib_memcpy_fast (ext->data + sizeof (ext->stream), target, name_len);
  if (sep->transport_proto == TRANSPORT_PROTO_TCP)
    sep->transport_proto = route->protocol;
}
