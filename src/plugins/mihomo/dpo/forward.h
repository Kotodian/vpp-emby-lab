/* SPDX-License-Identifier: Apache-2.0 */

#ifndef included_mihomo_forward_h
#define included_mihomo_forward_h

#include <mihomo/mihomo.h>
#include <vnet/sfdp/common.h>

typedef enum
{
  MIHOMO_NEXT_DROP,
  MIHOMO_NEXT_SFDP,
  MIHOMO_N_NEXT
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

#endif
