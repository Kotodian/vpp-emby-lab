/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2025 Cisco Systems, Inc.
 */

#include <sfdp_services/base/tcp-check/tcp_check.h>
#include <vnet/sfdp/timer/timer.h>

sfdp_tcp_check_main_t sfdp_tcp;

/* A local TCP endpoint sends its SYN-ACK outside the forwarding chain.
   Only its owner may confirm the handshake after transport acceptance. */
__clib_export int
sfdp_tcp_check_local_accept (u32 index)
{
  sfdp_session_t *session = sfdp_session_at_index (index);
  sfdp_tcp_check_session_state_t *tcp = &sfdp_tcp.state[index];
  const u32 waiting = SFDP_TCP_CHECK_SESSION_FLAG_WAIT_FOR_RESP_SYN |
		      SFDP_TCP_CHECK_SESSION_FLAG_WAIT_FOR_RESP_ACK_TO_SYN;
  if (session->owning_thread_index != vlib_get_thread_index () ||
      session->proto != IP_PROTOCOL_TCP || session->state != SFDP_SESSION_STATE_FSOL ||
      tcp->version != session->session_version ||
      (tcp->flags & ~SFDP_TCP_CHECK_SESSION_FLAG_SEEN_FIN_INIT) != waiting ||
      SFDP_SESSION_TIMER (session)->expiry_pending)
    return -1;

  sfdp_tenant_t *tenant = sfdp_tenant_at_index (&sfdp_main, session->tenant_idx);
  sfdp_timer_per_thread_data_t *ptd = sfdp_timer_get_per_thread_data (session->owning_thread_index);
  /* A FIN may reach SFDP before the queued transport accept callback.
     Match the half-close state and timer used for a subsequent FIN. */
  bool half_closed = tcp->flags & SFDP_TCP_CHECK_SESSION_FLAG_SEEN_FIN_INIT;
  tcp->flags = half_closed ? SFDP_TCP_CHECK_SESSION_FLAG_SEEN_FIN_INIT :
			     SFDP_TCP_CHECK_SESSION_FLAG_ESTABLISHED;
  u32 timeout = half_closed ? SFDP_TIMEOUT_INDEX (EMBRYONIC) : SFDP_TIMEOUT_INDEX (TCP_ESTABLISHED);
  session->state = SFDP_SESSION_STATE_ESTABLISHED;
  sfdp_session_timer_update_maybe_past (&ptd->wheel, SFDP_SESSION_TIMER (session),
					ptd->current_time, tenant->timeouts[timeout]);
  return 0;
}

static clib_error_t *
sfdp_tcp_check_init (vlib_main_t *vm)
{
  sfdp_tcp_check_main_t *vtcm = &sfdp_tcp;
  vec_validate (vtcm->state, sfdp_num_sessions ());
  /* By default, tag session for removal if fsol packet is not SYN */
  vtcm->fsol_non_syn_security = 0;
  return 0;
};

VLIB_INIT_FUNCTION (sfdp_tcp_check_init);
