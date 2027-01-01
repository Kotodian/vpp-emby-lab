/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo/mihomo.h>
#include <mihomo/proxy/pair.h>
#include <mihomo/proxy/stream.h>

/* Resolve a pinned policy leaf to the one-based Session binding. */
int
mihomo_stream_route (index_t index, mihomo_stream_route_t *route)
{
  if (pool_is_free_index (mihomo_main.outbounds, index))
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  mihomo_outbound_t *ob = mihomo_outbound_get (index);
  *route = (mihomo_stream_route_t) {};
  if (ob->action == MIHOMO_ACTION_DIRECT)
    return 0;
  u32 binding = ob->dpo.dpoi_index;
  session_outbound_t *bindings = mihomo_session_main.outbounds;
  if (ob->action != MIHOMO_ACTION_SESSION || !binding || pool_is_free_index (bindings, binding - 1))
    return VNET_API_ERROR_UNSUPPORTED;
  session_outbound_t *proxy = &bindings[binding - 1];
  const mihomo_stream_vft_t *vft = proxy->stream;
  if (!vft || (!vft->tcp && !vft->open))
    return VNET_API_ERROR_UNSUPPORTED;
  route->binding = binding;
  route->protocol = mihomo_session_stream_proto ();
  if (vft->endpoint)
    {
      u16 port;
      vft->endpoint (proxy->config, &route->peer, &port);
    }
  return 0;
}

void
mihomo_stream_ref (u32 index, bool acquire)
{
  mihomo_outbound_t *ob = mihomo_outbound_get (index);
  ASSERT (acquire || ob->memberships);
  if (acquire)
    ob->memberships++;
  else
    ob->memberships--;
}
