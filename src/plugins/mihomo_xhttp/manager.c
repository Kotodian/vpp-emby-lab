/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_xhttp/internal.h>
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
prepare_target (xh_open_t *r)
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
plan_open (xh_dial_t *d, bool retry, f64 now)
{
  u32 id = d - xh_dials;
  u32 owner = id / XH_FLOWS;
  xh_worker_t *w = &xh_workers[owner];
  const mihomo_xhttp_endpoint_t *ep = &d->request.endpoint;
  u32 first = retry ? d->parent + 1 : 0;
  d->parent = XH_PARENTS;
  if (!retry && !prepare_target (&d->request))
    goto dispatch;
  bool full = true;
  for (u32 i = 0; i < XH_PARENTS; i++)
    {
      xh_parent_t *p = &w->parents[i];
      u32 state = clib_atomic_load_acq_n (&p->state);
      full &= state != XH_FREE;
      if (i < first || state != XH_LIVE || p->endpoint.port != ep->port ||
	  p->endpoint.ip.ip4.as_u32 != ep->ip.ip4.as_u32 ||
	  strcmp (p->endpoint.hostname, ep->hostname))
	continue;
      u32 reserved = clib_atomic_load_acq_n (&p->reservations);
      if (reserved + clib_atomic_load_acq_n (&p->count) >= XH_PER_PARENT)
	continue;
      clib_atomic_fetch_add (&p->reservations, 1);
      d->parent = i;
      goto dispatch;
    }
  /* A whole batch may land on the same RX worker. Only this process
   * admits dials, and the terminal callback returns its credit. */
  if (!full && clib_atomic_load_acq_n (&xh_connecting) < XH_FLOWS)
    {
      clib_atomic_fetch_add_relax (&xh_connecting, 1);
      d->deadline = (u32) (u64) ((now + XH_TIMEOUT) * 1000) ?: 1;
      clib_atomic_store_rel_n (&d->state, XH_CONNECTING);
      xh_dispatch (transport_cl_thread (), XH_DIAL_CMD + id);
      return;
    }
dispatch:
  clib_atomic_store_rel_n (&d->state, XH_RESERVED);
  xh_dispatch (owner, XH_OPEN_CMD + id % XH_FLOWS);
}

static void
check_timeout (xh_watch_t *watch, u32 owner, u32 slot, u64 now)
{
  u64 activity = clib_atomic_load_acq_n (&watch->activity);
  u64 request = clib_atomic_load_acq_n (&watch->request);
  /* Bit 63 distinguishes a pending request from idle activity. */
  u64 expired;
  if (request && now >= (request & ~(1ULL << 63)) + XH_TIMEOUT * 1000)
    expired = request;
  else if (activity && now >= activity + XH_IDLE * 1000)
    expired = activity;
  else
    return;
  clib_atomic_store_rel_n (&watch->expired, expired);
  xh_dispatch (owner, slot);
}

static bool
manage (f64 now)
{
  u64 ms = now * 1000;
  bool active = false;
  for (u32 owner = 0; owner < vec_len (xh_workers); owner++)
    {
      xh_worker_t *w = &xh_workers[owner];
      for (u32 i = 0; i < XH_FLOWS; i++)
	{
	  xh_dial_t *d = &xh_dials[owner * XH_FLOWS + i];
	  u32 state = clib_atomic_load_acq_n (&d->state);
	  if (state == XH_NEW || state == XH_RETRY)
	    plan_open (d, state == XH_RETRY, now);
	  check_timeout (&w->watches[i], owner, i, ms);
	}
      for (u32 i = 0; i < XH_PARENTS; i++)
	{
	  xh_parent_t *p = &w->parents[i];
	  u32 state = clib_atomic_load_acq_n (&p->state);
	  if (state == XH_FREE || state == XH_RETIRING)
	    continue;
	  active = true;
	  if (clib_atomic_load_acq_n (&p->reservations) || clib_atomic_load_acq_n (&p->count))
	    continue;
	  if (state == XH_LIVE && ms < clib_atomic_load_acq_n (&p->idle_ms) + XH_TIMEOUT * 1000)
	    continue;
	  clib_atomic_store_rel_n (&p->state, XH_RETIRING);
	  xh_dispatch (owner, XH_RETIRE_CMD + i);
	}
    }
  return active;
}

static uword
manager (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  bool active = false;
  while (1)
    {
      if (active)
	vlib_process_wait_for_event_or_clock (vm, .1);
      else
	vlib_process_wait_for_event (vm);
      vlib_process_get_events (vm, 0);
      active = manage (vlib_time_now (vm));
    }
  return 0;
}

VLIB_REGISTER_NODE (xh_manager_node, static) = {
  .name = "mihomo-xhttp-manager",
  .type = VLIB_NODE_TYPE_PROCESS,
  .function = manager,
};
