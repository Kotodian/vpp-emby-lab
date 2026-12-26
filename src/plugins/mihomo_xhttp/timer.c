/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_xhttp/internal.h>

static vlib_node_registration_t xh_timer_node;

void
xh_wake (void)
{
  if (!xh_worker ()->running)
    vlib_node_set_interrupt_pending (vlib_get_main (), xh_timer_node.index);
}

void
xh_arm (xh_flow_t *f, u32 ms)
{
  xh_worker_t *w = xh_worker ();
  f64 now = xh_now ();
  if (f->timer != ~0U && f->due <= now + ms * .001)
    return;
  f->due = now + ms * .001;
  if (!w->wheel.last_run_time)
    w->wheel.last_run_time = now;
  if (f->timer != ~0U)
    tw_timer_stop_2t_1w_2048sl (&w->wheel, f->timer);
  u32 ticks = ms + (u32) (1000 * clib_max (0., now - w->wheel.last_run_time));
  f->timer = tw_timer_start_2t_1w_2048sl (&w->wheel, f - w->flows, 0, clib_min (ticks, 2047));
  xh_wake ();
}

static void
tick (xh_flow_t *f)
{
  f64 now = xh_now ();
  if (f->failed || f->cancelled || f->parent->closing)
    goto fail;
  if ((!f->get.headers && now - f->opened >= XH_TIMEOUT) ||
      (f->post_started && now - f->post_started >= XH_TIMEOUT) || now - f->activity >= XH_IDLE)
    {
      xh_release (f, XHTTP_TIMEOUT);
      return;
    }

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
  if (f->get.eof && !svm_fifo_max_dequeue (session_get_from_handle (f->get.session)->rx_fifo))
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
  if (f->timer == ~0U)
    {
      u32 ms = 100;
      if (!f->post_started && vec_len (f->pending))
	ms = 1 + (u32) (1000 * clib_max (0., f->next_post - now));
      xh_arm (f, ms);
    }
  return;
fail:
  xh_release (f, XHTTP_FAILED);
}

VLIB_NODE_FN (xh_timer_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  xh_worker_t *w = xh_worker ();
  f64 now = vlib_time_now (vm);
  w->running = true;
  if (now - w->wheel.last_run_time > 1.)
    w->wheel.last_run_time = now - .5;
  u32 *expired = tw_timer_expire_timers_2t_1w_2048sl (&w->wheel, now);
  u32 *index;
  /* A callback may wake another member of this same expired batch. */
  vec_foreach (index, expired)
    w->flows[*index].timer = ~0;
  vec_foreach (index, expired)
    if (w->flows[*index].timer == ~0U)
      tick (&w->flows[*index]);
  if (xh_scan (now))
    {
      f64 next = now + .1;
      for (xh_flow_t *f = w->flows; f < w->flows + XH_FLOWS; f++)
	if (f->notify)
	  next = clib_min (next, f->due);
      vlib_node_schedule (vm, node->node_index, clib_max (.001, next - now));
    }
  else
    w->wheel.last_run_time = 0;
  w->running = false;
  return 0;
}

VLIB_REGISTER_NODE (xh_timer_node, static) = {
  .name = "mihomo-xhttp-timer",
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};
