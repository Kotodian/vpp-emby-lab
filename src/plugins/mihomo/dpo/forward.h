/* SPDX-License-Identifier: Apache-2.0 */

#ifndef included_mihomo_forward_h
#define included_mihomo_forward_h

#include <mihomo/mihomo.h>

typedef struct
{
  u32 index;
  u32 target;
} mihomo_trace_t;

static u8 *
format_mihomo_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  mihomo_trace_t *trace = va_arg (*args, mihomo_trace_t *);
  return format (s, "index %u -> target %u", trace->index, trace->target);
}

always_inline uword
mihomo_forward (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame, bool is_rule)
{
  mihomo_main_t *mm = &mihomo_main;
  u32 *from = vlib_frame_vector_args (frame);
  u16 nexts[VLIB_FRAME_SIZE];
  vlib_buffer_t *buffers[VLIB_FRAME_SIZE];
  vlib_get_buffers (vm, from, buffers, frame->n_vectors);

  for (u32 i = 0; i < frame->n_vectors; i++)
    {
      u32 *index = &vnet_buffer (buffers[i])->ip.adj_index[VLIB_TX];
      const dpo_id_t *next = is_rule ? &mm->rules[*index].next : &mm->groups[*index].next;
      if (PREDICT_FALSE (buffers[i]->flags & VLIB_BUFFER_IS_TRACED))
	{
	  mihomo_trace_t *trace = vlib_add_trace (vm, node, buffers[i], sizeof (*trace));
	  trace->index = *index;
	  trace->target = is_rule ? next->dpoi_index : mm->groups[*index].selected;
	}
      *index = next->dpoi_index;
      nexts[i] = next->dpoi_next_node;
    }

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

#endif
