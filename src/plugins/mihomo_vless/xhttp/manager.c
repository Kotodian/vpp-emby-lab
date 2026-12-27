/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_vless/xhttp/internal.h>
#include <openssl/rand.h>

static vlib_node_registration_t xh_manager_node, xh_signal_node;

/* Remote process signals use the main RPC queue. Relay a coalesced
 * interrupt on main instead, without a worker lock or barrier. */
void
xh_signal_manager (void)
{
  clib_atomic_fence_rel ();
  vlib_node_set_interrupt_pending (vlib_get_first_main (), xh_signal_node.index);
}

VLIB_NODE_FN (xh_signal_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  ASSERT (vm->thread_index == 0);
  vlib_process_signal_event (vm, xh_manager_node.index, 0, 0);
  return 0;
}

VLIB_REGISTER_NODE (xh_signal_node, static) = {
  .name = "mihomo-xhttp-signal",
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};

static bool
prepare_target (xh_dial_t *r)
{
  u8 id[16];
  if (RAND_bytes (id, sizeof (id)) != 1)
    return false;
  id[6] = (id[6] & 15) | 0x40;
  id[8] = (id[8] & 63) | 0x80;
  const char *path = r->endpoint.path;
  const char *query = strchr (path, '?');
  u32 len = query ? query - path : strlen (path);
  r->query_offset = query && query[1] ? len + 1 : 0;
  char *dst = r->target;
  if (*path != '/')
    *dst++ = '/';
  clib_memcpy_fast (dst, path, len);
  dst += len;
  if (dst[-1] != '/')
    *dst++ = '/';
  r->base_len = dst - r->target;
  static const char hex[] = "0123456789abcdef";
  for (u32 i = 0; i < sizeof (id); i++)
    {
      if (i == 4 || i == 6 || i == 8 || i == 10)
	*dst++ = '-';
      *dst++ = hex[id[i] >> 4];
      *dst++ = hex[id[i] & 15];
    }
  r->target_len = dst - r->target;
  return true;
}

static void
plan_open (u32 id, bool retry, f64 now)
{
  xh_dial_t *d = &xh_dials[id];
  u32 owner = id / XH_FLOWS;
  xh_worker_t *w = &xh_workers[owner];
  const mihomo_xhttp_endpoint_t *ep = &d->endpoint;
  u32 first = retry ? d->parent_index + 1 : 0;
  d->parent_index = SESSION_INVALID_INDEX;
  if (d->cancelled || (!retry && !prepare_target (d)))
    goto dispatch;
  bool full = true;
  for (u32 i = 0; i < XH_PARENTS; i++)
    {
      xh_parent_t *p = xh_parent_get (w, i);
      u32 state = clib_atomic_load_acq_n (&p->state);
      full &= state != XH_FREE;
      if (i < first || state != XH_LIVE)
	continue;
      const xh_origin_t *origin = &w->origins[i];
      if (origin->port != ep->port || origin->ip.as_u32 != ep->ip.ip4.as_u32 ||
	  strcmp (origin->hostname, ep->hostname))
	continue;
      u32 reserved = clib_atomic_load_acq_n (&p->reservations);
      if (reserved + clib_atomic_load_acq_n (&p->count) >= XH_PER_PARENT)
	continue;
      clib_atomic_fetch_add (&p->reservations, 1);
      d->parent_index = i;
      goto dispatch;
    }
  /* A whole batch may land on the same RX worker. Only this process
   * admits dials, and the terminal callback returns its credit. */
  if (!full && clib_atomic_load_acq_n (&xh_connecting) < XH_FLOWS)
    {
      clib_atomic_fetch_add_relax (&xh_connecting, 1);
      if (!d->probe || session_connect_remaining_ms (d->deadline, now) > XH_TIMEOUT * 1000)
	d->deadline = (u32) (u64) ((now + XH_TIMEOUT) * 1000) ?: 1;
      clib_atomic_store_rel_n (xh_dial_state (id), XH_CONNECTING);
      xh_dispatch (transport_cl_thread (), XH_DIAL_CMD + id);
      return;
    }
dispatch:
  clib_atomic_store_rel_n (xh_dial_state (id), XH_RESERVED);
  xh_dispatch (owner, id % XH_FLOWS);
}

static f64
manage (f64 now)
{
  u64 ms = now * 1000;
  f64 next = 0;
  for (u32 owner = 0; owner < vec_len (xh_workers); owner++)
    {
      xh_worker_t *w = &xh_workers[owner];
      u64 pending = clib_atomic_swap_acq_n (&w->pending_dials, 0);
      u32 slot;
      foreach_set_bit_index (slot, pending)
	{
	  u32 state = clib_atomic_load_acq_n (&w->dial_state[slot]);
	  ASSERT (state == XH_NEW || state == XH_RETRY);
	  plan_open (owner * XH_FLOWS + slot, state == XH_RETRY, now);
	}
      for (u32 i = 0; i < XH_PARENTS; i++)
	{
	  xh_parent_t *p = xh_parent_get (w, i);
	  u32 state = clib_atomic_load_acq_n (&p->state);
	  if (state == XH_FREE || state == XH_RETIRING)
	    continue;
	  if (clib_atomic_load_acq_n (&p->reservations) || clib_atomic_load_acq_n (&p->count))
	    continue;
	  u64 expiry = clib_atomic_load_acq_n (&p->idle_ms) + XH_TIMEOUT * 1000;
	  if (state == XH_LIVE && ms < expiry)
	    {
	      f64 delay = (expiry - ms) * .001;
	      next = next ? clib_min (next, delay) : delay;
	      continue;
	    }
	  clib_atomic_store_rel_n (&p->state, XH_RETIRING);
	  xh_dispatch (owner, XH_RETIRE_CMD + i);
	}
    }
  return next;
}

static uword
manager (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  f64 delay = 0;
  while (1)
    {
      if (delay)
	vlib_process_wait_for_event_or_clock (vm, delay);
      else
	vlib_process_wait_for_event (vm);
      vlib_process_get_events (vm, 0);
      delay = manage (vlib_time_now (vm));
    }
  return 0;
}

VLIB_REGISTER_NODE (xh_manager_node, static) = {
  .name = "mihomo-xhttp-manager",
  .type = VLIB_NODE_TYPE_PROCESS,
  .function = manager,
};
