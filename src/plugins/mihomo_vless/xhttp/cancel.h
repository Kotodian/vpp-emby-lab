/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <vnet/session/application.h>
#include <vnet/session/application_interface.h>
#include <vnet/session/session.h>

/* Main has stopped the workers. Detach the HTTP half-open so transport
   cannot publish any more connect events. CONNECTED may already be queued
   on the RX owner, even after CL has freed the half-open. Order release
   behind those events using the application's own Session FIFOs. */
static inline u32
mihomo_http_cancel_connect (u32 app_index, session_handle_t handle, u32 index,
			    void (*ack) (session_t *))
{
  ASSERT (!vlib_get_thread_index () &&
	  (!vlib_num_workers () || vlib_worker_thread_barrier_held ()));
  app_worker_t *app = application_get_default_worker (application_get (app_index));
  session_t *ho = session_get_from_handle_if_valid (handle);
  if (ho && ho->app_wrk_index == app->wrk_index && (ho->flags & SESSION_F_HALF_OPEN) &&
      ho->opaque == index && ho->session_state == SESSION_STATE_CONNECTING)
    session_cleanup_half_open (handle);

  session_event_t event = {
    .event_type = SESSION_CTRL_EVT_RPC,
    .rpc_args = { .fp = ack, .arg = uword_to_pointer ((uword) index, void *) },
  };
  u32 pending = 0, owner;
  vec_foreach_index (owner, app->wrk_evts)
    if (clib_fifo_elts (app->wrk_evts[owner]))
      {
	app_worker_add_event_custom (app, owner, &event);
	pending++;
      }
  return pending;
}
