/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <mihomo_dns/resolver.h>
#include <vnet/session/session.h>
#include <vnet/session/application.h>
#include <vnet/session/application_interface.h>

#define DNS_STREAM_MAX 65535

void dns_stream_configure (u32 app_index, u32 owners, bootstrap_endpoint_t *endpoints);
int dns_stream_connected (u32 app_worker, u32 context, session_t *s, session_error_t error);
int dns_stream_rx (session_t *s);
void dns_stream_close (session_t *s);
void dns_stream_reset (session_t *s);
void dns_stream_cleanup (session_t *s, session_cleanup_ntf_t ntf);
int dns_doh_send (session_t *s, const bootstrap_endpoint_t *ep, const u8 *query, u32 length);
int dns_doh_headers (svm_fifo_t *rx, u32 *length, bool *streaming, u32 *age);
bool dns_doh_version (session_t *s, bootstrap_transport_t transport, bool *multiplexed);
