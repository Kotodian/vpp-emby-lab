/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <mihomo/proxy/pair.h>

typedef struct
{
  mihomo_session_stream_fn *set_stream;
  mihomo_session_target_domain_fn *target_domain;
  mihomo_session_target_domain_fn *final_domain;
  mihomo_wake_fn *wake_pair;
  u32 ip4_lookup;
} mihomo_outbound_main_t;

extern mihomo_outbound_main_t mihomo_outbound_main;
