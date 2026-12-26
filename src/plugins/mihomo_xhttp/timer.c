/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_xhttp/internal.h>

static vlib_node_registration_t xh_timer_node;

void
xh_publish_activity (xh_flow_t *f)
{
  xh_worker_t *w = xh_worker ();
  xh_watch_t *watch = &w->watches[f - w->flows];
  u64 generation = ((u32) f->handle / XH_FLOWS + 1ULL) << 32;
  u64 activity = generation | (u32) (u64) (f->activity * 1000);
  /* A pending GET always predates the first POST. */
  f64 start = f->get.headers ? f->post_started : f->opened;
  u64 request = start ? generation | (1ULL << 63) | (u32) (u64) (start * 1000) : 0;
  clib_atomic_store_rel_n (&watch->activity, activity);
  clib_atomic_store_rel_n (&watch->request, request);
}

void
xh_arm (xh_flow_t *f, u32 ms)
{
  xh_worker_t *w = xh_worker ();
  f64 now = xh_now ();
  xh_publish_activity (f);
  if (f->timer != ~0U && f->due <= now + ms * .001)
    return;
  f->due = now + ms * .001;
  if (!w->wheel.last_run_time)
    w->wheel.last_run_time = now;
  if (f->timer != ~0U)
    tw_timer_stop_2t_1w_2048sl (&w->wheel, f->timer);
  u32 ticks = ms + (u32) (1000 * clib_max (0., now - w->wheel.last_run_time));
  f->timer = tw_timer_start_2t_1w_2048sl (&w->wheel, f - w->flows, 0, clib_min (ticks, 2047));
  w->pending &= ~(1ULL << (f - w->flows));
  w->armed |= 1ULL << (f - w->flows);
  if (!w->running)
    vlib_node_set_interrupt_pending (vlib_get_main (), xh_timer_node.index);
}

static void
tick (xh_flow_t *f)
{
  f64 now = xh_now ();
  if (f->failed || f->cancelled || f->parent->closing)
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
  xh_publish_activity (f);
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
  w->running = true;
  if (now - w->wheel.last_run_time > 1.)
    w->wheel.last_run_time = now - .5;
  u32 *expired = tw_timer_expire_timers_2t_1w_2048sl (&w->wheel, now);
  u32 *index;
  /* A callback may wake another member of this same expired batch. */
  vec_foreach (index, expired)
    {
      w->flows[*index].timer = ~0;
      w->armed &= ~(1ULL << *index);
      w->pending |= 1ULL << *index;
    }
  for (u32 n = 0; w->pending && n < XH_BATCH; n++)
    {
      u32 slot = count_trailing_zeros (w->pending);
      w->pending &= w->pending - 1;
      tick (&w->flows[slot]);
    }
  if (w->pending)
    vlib_node_set_interrupt_pending (vm, node->node_index);
  else if (w->armed)
    {
      f64 next = now + 1.;
      for (u64 bits = w->armed; bits; bits &= bits - 1)
	next = clib_min (next, w->flows[count_trailing_zeros (bits)].due);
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
