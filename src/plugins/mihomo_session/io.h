/* SPDX-License-Identifier: Apache-2.0 */

#ifndef included_mihomo_session_io_h
#define included_mihomo_session_io_h

#include <vnet/session/session.h>
#include <mihomo_session/pair.h>

static_always_inline mihomo_io_t
mihomo_session_io (session_t *s)
{
  return (mihomo_io_t){ .rx_fifo = s->rx_fifo,
			.tx_fifo = s->tx_fifo,
			.handle = s->handle,
			.thread_index = s->thread_index };
}

/* Intermediate links are pumped by their owner, without transport events. */
static_always_inline bool
mihomo_notify_rx (svm_fifo_t *rx, session_handle_t handle, u32 consumed)
{
  if (handle == SESSION_INVALID_HANDLE || !consumed || !svm_fifo_needs_deq_ntf (rx, consumed))
    return true;
  svm_fifo_clear_deq_ntf (rx);
  return !session_program_transport_io_evt (handle, SESSION_IO_EVT_RX);
}

static_always_inline bool
mihomo_notify_tx (svm_fifo_t *tx, session_handle_t handle)
{
  if (handle == SESSION_INVALID_HANDLE || !svm_fifo_set_event (tx))
    return true;
  if (!session_program_tx_io_evt (handle, SESSION_IO_EVT_TX))
    return true;
  svm_fifo_unset_event (tx);
  return false;
}

/* Reserve a whole record, mapping its first span. Zero means backpressure.
   Recheck after subscribing so a concurrent dequeue cannot lose the wakeup. */
static_always_inline int
mihomo_record_reserve (mihomo_io_t *io, svm_fifo_seg_t *seg, u32 size)
{
  svm_fifo_t *tx = io->tx_fifo;
  int rv = svm_fifo_provision_chunks (tx, seg, 1, size);
  if (rv == SVM_FIFO_EFULL && io->handle != SESSION_INVALID_HANDLE)
    {
      svm_fifo_add_want_deq_ntf (tx, SVM_FIFO_WANT_DEQ_NOTIF);
      rv = svm_fifo_provision_chunks (tx, seg, 1, size);
    }
  return rv == SVM_FIFO_EFULL ? 0 : rv;
}

static_always_inline bool
mihomo_record_commit (mihomo_io_t *io, const svm_fifo_seg_t *seg, u8 *data, u32 size)
{
  if (data == seg->data)
    svm_fifo_enqueue_nocopy (io->tx_fifo, size);
  else
    {
      svm_fifo_seg_t record = { .data = data, .len = size };
      if (svm_fifo_enqueue_segments (io->tx_fifo, &record, 1, 0) != size)
	return false;
    }
  return mihomo_notify_tx (io->tx_fifo, io->handle);
}

#endif
