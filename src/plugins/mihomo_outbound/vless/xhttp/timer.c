/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_outbound/vless/xhttp/internal.h>

static vlib_node_registration_t xh_timer_node;

static_always_inline f64
flow_timeout (const xh_flow_t *f)
{
  f64 due = f->activity + XH_IDLE;
  f64 request = f->get.headers ? f->post_started : f->opened;
  if (request)
    due = clib_min (due, request + XH_TIMEOUT);
  return due;
}

void
xh_arm (xh_flow_t *f, u32 ms)
{
  xh_worker_t *w = xh_worker ();
  u64 bit = 1ULL << (f - w->flows);
  f64 due = xh_now () + ms * .001;
  if ((w->armed & bit) && f->due <= due)
    return;
  f->due = due;
  w->armed |= bit;
  if (!w->running)
    vlib_node_set_interrupt_pending (vlib_get_main (), xh_timer_node.index);
}

static void
tick (xh_flow_t *f)
{
  f64 now = xh_now ();
  xh_parent_t *p = xh_parent_get (xh_worker (), f->parent_index);
  if (!p || f->failed || f->cancelled || p->closing)
    goto fail;
  if (!f->ready)
    {
      f->ready = true;
      f->notify (f->cookie, f->handle, XHTTP_READY);
    }
  if (f->readable && !f->cancelled)
    {
      f->readable = false;
      f->notify (f->cookie, f->handle, XHTTP_READABLE);
    }
  if (f->cancelled)
    return;
  if (f->get.eof && !f->buffered &&
      !svm_fifo_max_dequeue (session_get_from_handle (f->get.session)->rx_fifo))
    {
      xh_release (f, XHTTP_EOF);
      return;
    }

  if (f->post.eof)
    {
      /* H2 resets a length-delimited response to WAIT_APP_METHOD.
       * Streaming END_STREAM instead closes the application session. */
      if (f->post.streaming)
	{
	  xh_drop (f->post.session);
	  f->post = (xh_stream_t){ .session = SESSION_INVALID_HANDLE };
	  /* The close event returns the slot asynchronously. */
	  xh_arm (f, 1);
	  return;
	}
      f->post = (xh_stream_t){ .session = f->post.session };
      f->post_started = 0;
    }
  if (f->post.session == SESSION_INVALID_HANDLE)
    {
      int rv = xh_child (f, &f->post);
      if (rv == SESSION_E_MAX_STREAMS_HIT)
	{
	  xh_arm (f, XH_INTERVAL_MS);
	  return;
	}
      if (rv)
	goto fail;
      f->post_started = 0;
    }
  if (!f->post_started && vec_len (f->pending) && now >= f->next_post)
    {
      if (xh_request (f, true))
	goto fail;
      f->sequence++;
      f->post_started = now;
      f->next_post = now + XH_INTERVAL_MS * .001;
      vec_reset_length (f->pending);
      if (f->writable)
	{
	  f->writable = false;
	  f->notify (f->cookie, f->handle, XHTTP_WRITABLE);
	}
    }
  if (!f->post_started && vec_len (f->pending))
    xh_arm (f, 1 + (u32) (1000 * clib_max (0., f->next_post - now)));
  return;
fail:
  xh_release (f, XHTTP_FAILED);
}

VLIB_NODE_FN (xh_timer_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  xh_worker_t *w = xh_worker ();
  f64 now = vlib_time_now (vm);
  u32 processed = 0, slot;

  /* VLIB schedules this node on the owner's timing wheel. Consume each
   * bit before calling the client so a reentrant arm survives this pass. */
  w->running = true;
  if (vlib_node_is_scheduled (vm, node->node_index))
    vlib_node_unschedule (vm, node->node_index);
  /* Activity can extend a timeout. Keep a lower bound until it fires,
     so ordinary IO only touches slots with pending work. */
  bool expiring = w->next_timeout <= now;
  u64 pending = expiring ? ~w->free_flows : w->armed;
  if (expiring)
    w->next_timeout = CLIB_F64_MAX;
  while (pending)
    {
      u64 rest = pending & (~0ULL << w->next_timer);
      slot = count_trailing_zeros (rest ? rest : pending);
      pending &= ~(1ULL << slot);
      xh_flow_t *f = &w->flows[slot];
      u64 bit = 1ULL << slot;
      if (w->free_flows & bit)
	continue;
      if (expiring && flow_timeout (f) <= now)
	xh_release (f, XHTTP_TIMEOUT);
      else if ((w->armed & bit) && f->due <= now)
	{
	  w->armed &= ~bit;
	  tick (f);
	}
      else
	{
	  if (expiring)
	    w->next_timeout = clib_min (w->next_timeout, flow_timeout (f));
	  continue;
	}
      if (!(w->free_flows & bit))
	w->next_timeout = clib_min (w->next_timeout, flow_timeout (f));
      w->next_timer = (slot + 1) % XH_FLOWS;
      if (++processed == XH_BATCH)
	break;
    }
  w->running = false;

  if (~w->free_flows)
    {
      if (expiring && pending)
	w->next_timeout = now;
      f64 next = w->next_timeout;
      foreach_set_bit_index (slot, w->armed)
	next = clib_min (next, w->flows[slot].due);
      f64 delay = next - vlib_time_now (vm);
      if (delay <= 0)
	vlib_node_set_interrupt_pending (vm, node->node_index);
      else
	vlib_node_schedule (vm, node->node_index, delay);
    }
  return processed;
}

VLIB_REGISTER_NODE (xh_timer_node, static) = {
  .name = "mihomo-xhttp-timer",
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};
