/* SPDX-License-Identifier: Apache-2.0 */

#ifndef included_mihomo_forward_h
#define included_mihomo_forward_h

#include <mihomo/mihomo.h>
#include <vnet/sfdp/common.h>
#include <vnet/tcp/tcp_packet.h>
#include <vnet/udp/udp_packet.h>

/* Private graph edge from the SFDP owner. Native FIB DPO indices have
   this bit clear. The rule node consumes it before dereferencing the pool. */
#define MIHOMO_RULE_RESUME (1U << 31)

typedef enum
{
  MIHOMO_NEXT_DROP,
  MIHOMO_NEXT_SFDP,
  MIHOMO_N_NEXT,
  MIHOMO_NEXT_RULE = MIHOMO_N_NEXT,
  MIHOMO_GROUP_N_NEXT
} mihomo_next_t;

/* The supported synchronous service chain preserves the SFDP opaque header.
   The originating worker alone can use the DPO selection for a new session. */
typedef struct
{
  sfdp_buffer_opaque_t sfdp;
  index_t selected;
  clib_thread_index_t ingress_thread;
  dpo_type_t source_type;
} __attribute__ ((may_alias)) mihomo_buffer_opaque_t;

STATIC_ASSERT (sizeof (mihomo_buffer_opaque_t) <= VNET_BUFFER_OPAQUE_SIZE,
	       "Mihomo metadata exceeds VNET buffer opaque space");

static_always_inline mihomo_buffer_opaque_t *
mihomo_buffer (vlib_buffer_t *b)
{
  return vnet_buffer_get_opaque (b);
}

typedef struct
{
  u32 index;
  u32 target;
} mihomo_trace_t;

static inline u8 *
format_mihomo_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  mihomo_trace_t *trace = va_arg (*args, mihomo_trace_t *);
  return format (s, "index %u -> target %u", trace->index, trace->target);
}

always_inline void
mihomo_trace (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b, u32 index, u32 target)
{
  if (PREDICT_FALSE (b->flags & VLIB_BUFFER_IS_TRACED))
    {
      mihomo_trace_t *trace = vlib_add_trace (vm, node, b, sizeof (*trace));
      trace->index = index;
      trace->target = target;
    }
}

static inline u16
mihomo_forward_outbound (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b, u32 index,
			 index_t outbound)
{
  mihomo_trace (vm, node, b, index, outbound);
  const dpo_id_t *next = mihomo_main.bindings[index].sniff_generation ?
			   &mihomo_main.sniff_dpo :
			   &mihomo_outbound_get (outbound)->dpo;
  /* SFDP and ip share the primary buffer opaque union. */
  vnet_buffer (b)->ip = (typeof (vnet_buffer (b)->ip)){
    .adj_index = { [VLIB_RX] = INDEX_INVALID, [VLIB_TX] = next->dpoi_index },
    .rx_sw_if_index = ~0,
  };
  return next->dpoi_next_node;
}

static inline bool
mihomo_valid_transport (vlib_buffer_t *b, ip4_header_t *ip)
{
  u32 len = clib_net_to_host_u16 (ip->length);
  u32 min_l4 = ip->protocol == IP_PROTOCOL_TCP ? sizeof (tcp_header_t) : sizeof (udp_header_t);
  /* sfdp-tcp-check expects the transport header immediately after the IPv4 header. */
  if (ip4_header_bytes (ip) != sizeof (*ip) || len < sizeof (*ip) + min_l4 ||
      b->current_length < sizeof (*ip) + min_l4)
    return false;
  void *l4 = ip4_next_header (ip);
  if (ip->protocol == IP_PROTOCOL_UDP)
    return clib_net_to_host_u16 (((udp_header_t *) l4)->length) == len - sizeof (*ip);
  u32 bytes = tcp_header_bytes ((tcp_header_t *) l4);
  return bytes >= min_l4 && bytes <= len - sizeof (*ip) &&
	 bytes <= b->current_length - sizeof (*ip);
}

#endif
