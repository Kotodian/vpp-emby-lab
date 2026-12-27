/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_vless/xhttp/internal.h>

static void
consumed (session_t *s, u32 n)
{
  if (n && svm_fifo_needs_deq_ntf (s->rx_fifo, n))
    {
      svm_fifo_clear_deq_ntf (s->rx_fifo);
      session_program_transport_io_evt (s->handle, SESSION_IO_EVT_RX);
    }
}

static xh_flow_t *
flow_for (session_t *s)
{
  if (s->thread_index != vlib_get_thread_index () || s->opaque >= 2 * XH_FLOWS)
    return 0;
  xh_flow_t *f = &xh_worker ()->flows[s->opaque / 2];
  xh_stream_t *st = s->opaque & 1 ? &f->post : &f->get;
  return f->notify && st->session == s->handle ? f : 0;
}

int
xh_rx (session_t *s)
{
  xh_flow_t *f = flow_for (s);
  if (!f)
    return 0;
  xh_stream_t *st = s->handle == f->get.session ? &f->get : &f->post;
  svm_fifo_t *rx = s->rx_fifo;
  u32 available = svm_fifo_max_dequeue_cons (rx);
  xh_peak (&xh_counters.peak_rx_fifo, available);
  if (!available)
    return 0;
  if (!st->headers)
    {
      http_msg_t msg;
      if (svm_fifo_dequeue (rx, sizeof (msg), (u8 *) &msg) != sizeof (msg) ||
	  msg.type != HTTP_MSG_REPLY || msg.code != HTTP_STATUS_OK ||
	  msg.data.body_offset > available - sizeof (msg))
	{
	  f->failed = true;
	  xh_arm (f, 1);
	  return 0;
	}
      st->headers = true;
      st->streaming = msg.data.type == HTTP_MSG_DATA_STREAMING;
      st->remaining = msg.data.body_len;
      svm_fifo_dequeue_drop (rx, msg.data.body_offset);
      consumed (s, sizeof (msg) + msg.data.body_offset);
      available -= sizeof (msg) + msg.data.body_offset;
    }
  if (st == &f->post)
    {
      svm_fifo_dequeue_drop (rx, available);
      consumed (s, available);
      if (!st->streaming)
	{
	  if (available > st->remaining)
	    f->failed = true;
	  else
	    st->remaining -= available;
	}
    }
  else if (available)
    f->readable = true;
  if (!st->streaming && !st->remaining)
    st->eof = true;
  f->activity = xh_now ();
  xh_arm (f, 1);
  return 0;
}

int
mihomo_xhttp_read (u64 handle, u8 *dst, u32 size)
{
  xh_flow_t *f = xh_lookup (handle);
  if (!f || f->failed || (!dst && size))
    return -1;
  if (!f->get.headers || !size)
    return 0;
  session_t *s = session_get_from_handle (f->get.session);
  u32 n = clib_min (size, svm_fifo_max_dequeue_cons (s->rx_fifo));
  if (!n)
    return 0;
  int rv = svm_fifo_dequeue (s->rx_fifo, n, dst);
  if (rv <= 0)
    return rv;
  consumed (s, rv);
  f->activity = xh_now ();
  if (!f->get.streaming)
    {
      f->get.remaining -= rv;
      f->get.eof = f->get.remaining == 0;
    }
  xh_publish_activity (f);
  if (f->get.eof)
    xh_arm (f, 1);
  return rv;
}

static xh_parent_t *
parent_for (session_t *s)
{
  if (s->thread_index != vlib_get_thread_index ())
    return 0;
  xh_parent_t *p = xh_parent_get (xh_worker (), s->opaque & ~XH_PARENT_BIT);
  return p && p->session == s->handle ? p : 0;
}

static void
closed (session_t *s, bool reset)
{
  if (s->opaque == ~0U)
    return;
  if (s->opaque & XH_PARENT_BIT)
    {
      xh_parent_t *p = parent_for (s);
      if (p)
	xh_parent_closed (p);
      return;
    }
  xh_flow_t *f = flow_for (s);
  if (!f)
    return;
  xh_stream_t *st = s->handle == f->get.session ? &f->get : &f->post;
  if (!reset)
    xh_rx (s);
  if (reset || !st->headers ||
      (!st->streaming && st->remaining > svm_fifo_max_dequeue (s->rx_fifo)))
    f->failed = true;
  else
    st->eof = true;
  xh_arm (f, 1);
}

void
xh_disconnect (session_t *s)
{
  closed (s, false);
}

void
xh_reset (session_t *s)
{
  closed (s, true);
}

/* Invalidate handles before the Session pool can reuse them. Local closes
 * already detached their opaque, so only unsolicited cleanup reaches here. */
void
xh_cleanup (session_t *s, session_cleanup_ntf_t ntf)
{
  if (s->opaque == ~0U || ntf == SESSION_CLEANUP_TRANSPORT)
    return;
  if (s->opaque & XH_PARENT_BIT)
    {
      xh_parent_t *p = parent_for (s);
      if (p)
	{
	  xh_parent_closed (p);
	  p->session = SESSION_INVALID_HANDLE;
	}
      return;
    }
  xh_flow_t *f = flow_for (s);
  if (f)
    {
      xh_stream_t *st = s->handle == f->get.session ? &f->get : &f->post;
      st->session = SESSION_INVALID_HANDLE;
      f->failed = true;
      xh_arm (f, 1);
    }
}
