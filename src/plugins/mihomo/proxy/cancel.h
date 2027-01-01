/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <vnet/session/application.h>
#include <vnet/session/application_interface.h>
#include <vnet/session/session.h>

/* Under the publication barrier, detach the half-open and invalidate any
   CONNECTED events already queued on RX owners before reusing contexts. */
static inline void
mihomo_cancel_connect (u32 app_index, session_handle_t handle, u32 index, uword **cancelled)
{
  ASSERT (vlib_thread_is_main_w_barrier ());
  app_worker_t *app = application_get_default_worker (application_get (app_index));
  session_t *ho = handle == SESSION_INVALID_HANDLE ? 0 : session_get_from_handle_if_valid (handle);
  if (ho && ho->app_wrk_index == app->wrk_index && (ho->flags & SESSION_F_HALF_OPEN) &&
      ho->opaque == index && ho->session_state == SESSION_STATE_CONNECTING)
    session_cleanup_half_open (handle);
  *cancelled = clib_bitmap_set (*cancelled, index, 1);
}

static inline void
mihomo_cancel_flush (u32 app_index, uword *cancelled)
{
  if (!cancelled)
    return;
  app_worker_t *worker = application_get_default_worker (application_get (app_index));
  app_worker_invalidate_connects (worker, cancelled);
  clib_bitmap_free (cancelled);
}
