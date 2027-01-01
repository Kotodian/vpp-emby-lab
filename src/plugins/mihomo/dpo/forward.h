/* SPDX-License-Identifier: Apache-2.0 */

#ifndef included_mihomo_forward_h
#define included_mihomo_forward_h

#include <mihomo/flow/session.h>
#include <vnet/sfdp/common.h>
#include <vnet/ip/ip4_inlines.h>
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
  union
  {
    index_t group_index;
    index_t fib_index;
    index_t outbound_index;
  };
  clib_thread_index_t ingress_thread;
  dpo_type_t source_type;
} __attribute__ ((may_alias)) mihomo_buffer_opaque_t;

STATIC_ASSERT_OFFSET_OF (mihomo_buffer_opaque_t, outbound_index, 16);
STATIC_ASSERT (STRUCT_OFFSET_OF (vnet_buffer_opaque_t, ip.adj_index[VLIB_TX]) + sizeof (u32) <=
		 STRUCT_OFFSET_OF (vnet_buffer_opaque_t, unused) +
		   STRUCT_OFFSET_OF (mihomo_buffer_opaque_t, outbound_index),
	       "Rule DPO overwrites selected outbound");
STATIC_ASSERT (sizeof (mihomo_buffer_opaque_t) <= VNET_BUFFER_OPAQUE_SIZE,
	       "Mihomo metadata exceeds VNET buffer opaque space");

#define mihomo_buffer(b)                                                                           \
  ((mihomo_buffer_opaque_t *) ((u8 *) (b)->opaque +                                                \
			       STRUCT_OFFSET_OF (vnet_buffer_opaque_t, unused)))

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
  if (trace->target == INDEX_INVALID)
    return format (s, "index %u -> deferred", trace->index);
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

/* Only new sessions consume a position. The SFDP owner keeps the leaf
   outbound, so later packets never chase a mutable group hierarchy. */
static_always_inline index_t
mihomo_group_pick (index_t id, ip4_address_t dst, bool advance, bool stateless)
{
  u32 thread = vlib_get_thread_index ();
  u64 now = advance ? 1 + (u64) (vlib_time_now (vlib_get_main ()) * 1000) : 0;
  for (u32 level = 0; level < MIHOMO_GROUP_DEPTH; level++)
    {
      mihomo_group_t *g = mihomo_group_get (id);
      mihomo_cursor_t *cursor = g->cursors + thread;
      if (advance)
	clib_atomic_store_relax_n (&cursor->last_used_ms, now);
      if (g->mode < MIHOMO_ROUND_ROBIN)
	{
	  index_t selected = clib_atomic_load_acq_n (&g->selected);
	  if (!g->mode || selected == INDEX_INVALID)
	    return selected;
	  mihomo_child_t child = g->children[selected];
	  if (!child.is_group)
	    return child.index;
	  id = child.index;
	  continue;
	}
      load_balance_t *lb = load_balance_get (g->next.dpoi_index);
      u32 bucket;
      if (g->mode == MIHOMO_CONSISTENT_HASH)
	{
	  ip4_header_t key = { .dst_address = dst };
	  bucket = ip4_compute_flow_hash (&key, lb->lb_hash_config) & lb->lb_n_buckets_minus_1;
	}
      else
	{
	  u32 *position = stateless ? &cursor->stateless_position : &cursor->position;
	  bucket = *position;
	  if (advance)
	    *position = bucket + 1 == vec_len (g->eligible) ? 0 : bucket + 1;
	}
      const dpo_id_t *next = load_balance_get_bucket_i (lb, bucket);
      u32 pos = g->eligible[bucket];
      if (next->dpoi_type != mihomo_main.group_type)
	return g->children[pos].index;
      id = next->dpoi_index;
    }
  return INDEX_INVALID;
}

static_always_inline index_t
mihomo_rule_pick (index_t rule, ip4_address_t dst, bool advance)
{
  return mihomo_group_pick (mihomo_rule_next (rule)->dpoi_index, dst, advance, false);
}

static inline u16
mihomo_forward_outbound (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b, u32 index,
			 index_t outbound)
{
  mihomo_trace (vm, node, b, index, outbound);
  const dpo_id_t *next = mihomo_flow (index)->binding.sniff_slot ?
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
