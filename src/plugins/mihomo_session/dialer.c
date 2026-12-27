/* SPDX-License-Identifier: Apache-2.0 */
#include <vnet/plugin/plugin.h>
#include <mihomo_session/pair.h>
#include <vlibapi/api.h>
#include <vlib/api/api.h>
#include <mihomo_session/mihomo_dialer.api_enum.h>
#include <mihomo_session/mihomo_dialer.api_types.h>

typedef struct
{
  u32 source;
  i32 target;
  bool group;
} dialer_t;

STATIC_ASSERT_SIZEOF (dialer_t, 12);

static dialer_t *bindings;
static int (*group_lock) (const char *, u32 *);
static const u8 *(*group_name) (u32);
static void (*group_unlock) (u32);
static int (*group_pick) (u32, ip4_address_t);
static u16 msg_id_base;
#define REPLY_MSG_ID_BASE msg_id_base
#include <vlibapi/api_helper_macros.h>

static_always_inline session_outbound_t *
outbound (u32 index)
{
  return pool_elt_at_index (mihomo_session_main.outbounds, index - 1);
}

static u32
lookup (const u8 *name)
{
  uword *index = hash_get_mem (mihomo_session_main.outbound_by_name, name);
  return index ? *index + 1 : 0;
}

/* Locks pin both names. Only control-plane reads need the string. */
static void
binding_name (const dialer_t *d, u8 *dst)
{
  clib_memset (dst, 0, 128);
  if (d->group)
    {
      const u8 *name = group_name (d->target);
      clib_memcpy_fast (dst, name, vec_len (name));
      return;
    }
  const char *name = d->target > 0 ? outbound (d->target)->name :
		     d->target < 0 ? "REJECT" :
				     "DIRECT";
  clib_memcpy_fast (dst, name, strlen (name));
}

static bool
valid (const u8 *name)
{
  u32 len = strnlen ((const char *) name, 128);
  for (u32 i = len + 1; i < 128; i++)
    if (name[i])
      return false;
  return len && len < 128;
}

/* A group can change selection after configuration. Validate every selected
   edge before handing the immutable path to the transport owner. */
int
mihomo_dialer_resolve (u32 source, bool udp, u32 *path)
{
  u32 count = 0;
  while (source)
    {
      if (count == MIHOMO_DIALER_DEPTH ||
	  pool_is_free_index (mihomo_session_main.outbounds, source - 1))
	return -1;
      for (u32 i = 0; i < count; i++)
	if (path[i] == source)
	  return -1;
      session_outbound_t *ob = outbound (source);
      const mihomo_stream_vft_t *stream = ob->stream;
      if (!stream)
	return -1;
      if (udp)
	{
	  const mihomo_dgram_vft_t *dg = stream->datagram;
	  if (!dg || (dg->enabled && !dg->enabled (ob->config)))
	    return -1;
	  if (dg->open)
	    {
	      path[count] = source;
	      return count + 1;
	    }
	  if (!count && dg->tunnel)
	    udp = false;
	  else if (!dg->native_udp || !dg->link || !dg->codec)
	    return -1;
	}
      else if (!stream->tcp && !stream->open)
	return -1;
      path[count++] = source;
      if (!ob->dialer)
	return stream->require_dialer && stream->require_dialer (ob->config) ? -1 : (int) count;
      dialer_t *binding = pool_elt_at_index (bindings, ob->dialer - 1);
      int target = binding->target;
      if (binding->group)
	{
	  ip4_address_t server;
	  u16 port;
	  stream->endpoint (ob->config, &server, &port);
	  target = group_pick (binding->target, server);
	}
      if (target < 0)
	return -1;
      source = target;
    }
  return count;
}

static void
unlock (dialer_t *d)
{
  if (d->group)
    group_unlock (d->target);
  else if (d->target > 0)
    outbound (d->target)->locks--;
}

/* A newly appended tail also extends all paths leading to its source.
   Dynamic group edges are checked against the selected path at open. */
static bool
fits_path (u32 start, u32 source, u32 target)
{
  for (u32 depth = 0; depth < MIHOMO_DIALER_DEPTH; depth++)
    {
      if (start == source)
	{
	  start = target;
	  continue;
	}
      u32 edge = outbound (start)->dialer;
      if (!edge)
	return true;
      dialer_t *d = pool_elt_at_index (bindings, edge - 1);
      if (d->group || d->target <= 0)
	return true;
      start = d->target;
    }
  return false;
}

static int
bind_dialer (vl_api_mihomo_dialer_add_del_t *mp)
{
  if (!valid (mp->name) || (mp->is_add && !valid (mp->dialer)))
    return VNET_API_ERROR_INVALID_VALUE;
  u32 source = lookup (mp->name);
  if (!source)
    return mp->is_add ? VNET_API_ERROR_NO_SUCH_ENTRY : 0;
  session_outbound_t *ob = outbound (source);
  dialer_t *old = ob->dialer ? pool_elt_at_index (bindings, ob->dialer - 1) : 0;
  if (!mp->is_add && !old)
    return 0;
  if (old && mp->is_add && old->group == mp->is_group)
    {
      u8 current[sizeof (mp->dialer)];
      binding_name (old, current);
      if (!memcmp (mp->dialer, current, sizeof (current)))
	return 0;
    }
  if (!ob->stream || !ob->stream->endpoint)
    return VNET_API_ERROR_UNSUPPORTED;
  if (pair_uses_outbound (source))
    return VNET_API_ERROR_RSRC_IN_USE;
  if (!mp->is_add)
    {
      unlock (old);
      pool_put (bindings, old);
      ob->dialer = 0;
      return 0;
    }
  dialer_t next = { .source = source, .group = mp->is_group };
  const char *name = (const char *) mp->dialer;
  if (next.group)
    {
      if (!group_lock || !group_name || !group_unlock || !group_pick)
	return VNET_API_ERROR_UNSUPPORTED;
      u32 index;
      int rv = group_lock (name, &index);
      if (rv)
	return rv;
      next.target = index;
    }
  else if (!strcmp (name, "REJECT"))
    next.target = -1;
  else if (strcmp (name, "DIRECT"))
    {
      u32 target = lookup (mp->dialer);
      if (!target)
	return VNET_API_ERROR_NO_SUCH_ENTRY;
      session_outbound_t *peer = outbound (target);
      if (!peer->stream || (!peer->stream->tcp && !peer->stream->open))
	return VNET_API_ERROR_UNSUPPORTED;
      if (!fits_path (source, source, target))
	return VNET_API_ERROR_INVALID_VALUE;
      /* A fresh source without inbound references has no ancestors. */
      if (ob->locks)
	{
	  dialer_t *d;
	  pool_foreach (d, bindings)
	    if (!d->group && d->target > 0 && !fits_path (d->source, source, target))
	      return VNET_API_ERROR_INVALID_VALUE;
	}
      peer->locks++;
      next.target = target;
    }
  if (old)
    unlock (old);
  else
    {
      pool_get (bindings, old);
      ob->dialer = 1 + (old - bindings);
    }
  *old = next;
  return 0;
}

static void
vl_api_mihomo_dialer_add_del_t_handler (vl_api_mihomo_dialer_add_del_t *mp)
{
  vl_api_mihomo_dialer_add_del_reply_t *rmp;
  int rv = bind_dialer (mp);
  REPLY_MACRO_END (VL_API_MIHOMO_DIALER_ADD_DEL_REPLY);
}

static void
vl_api_mihomo_dialer_dump_t_handler (vl_api_mihomo_dialer_dump_t *mp)
{
  vl_api_registration_t *rp = vl_api_client_index_to_registration (mp->client_index);
  vl_api_mihomo_dialer_details_t *rmp;
  u32 context = mp->context;
  dialer_t *d;
  if (!rp)
    return;
  pool_foreach (d, bindings)
    {
      const char *name = outbound (d->source)->name;
      REPLY_MACRO_DETAILS4_END (VL_API_MIHOMO_DIALER_DETAILS, rp, context, ({
				  clib_memset (rmp->name, 0, sizeof (rmp->name));
				  clib_memcpy_fast (rmp->name, name, strlen (name));
				  binding_name (d, rmp->dialer);
				  rmp->is_group = d->group;
				}));
    }
}

#include <mihomo_session/mihomo_dialer.api.c>

static clib_error_t *
dialer_init (vlib_main_t *vm)
{
  group_lock = vlib_get_plugin_symbol ("mihomo_plugin.so", "mihomo_dialer_group_lock");
  group_name = vlib_get_plugin_symbol ("mihomo_plugin.so", "mihomo_dialer_group_name");
  group_unlock = vlib_get_plugin_symbol ("mihomo_plugin.so", "mihomo_dialer_group_unlock");
  group_pick = vlib_get_plugin_symbol ("mihomo_plugin.so", "mihomo_dialer_group_pick");
  msg_id_base = setup_message_id_table ();
  vl_api_set_msg_thread_safe (vlibapi_get_main (), msg_id_base + VL_API_MIHOMO_DIALER_DUMP, 1);
  return 0;
}

VLIB_API_INIT_FUNCTION (dialer_init);
