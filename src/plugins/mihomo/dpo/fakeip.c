/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo/flow/fakeip.h>
#include <vnet/fib/ip4_fib.h>
#include <vnet/dpo/load_balance.h>

mihomo_fakeip_route_t *mihomo_fakeip_routes;
dpo_type_t mihomo_fakeip_type;
static u32 generation;

bool
mihomo_fakeip_conflict (u32 fib, ip4_address_t address, u8 len)
{
  if (!mihomo_fakeip_enabled (fib))
    return false;
  mihomo_fakeip_route_t *r = &mihomo_fakeip_routes[fib];
  return len >= r->len && (address.as_u32 & ip4_main.fib_masks[r->len]) == r->base.as_u32;
}

static void
set_return_feature (u32 sw_if_index, bool enable)
{
  vnet_feature_enable_disable ("ip4-unicast", "mihomo-fakeip-return", sw_if_index, enable, 0, 0);
}

static void
table_bind (ip4_main_t *im, uword opaque, u32 sw_if_index, u32 fib, u32 old)
{
  if (mihomo_fakeip_enabled (fib) != mihomo_fakeip_enabled (old))
    set_return_feature (sw_if_index, mihomo_fakeip_enabled (fib));
}

/* The mapping plugin serializes pool changes under the worker barrier and
   drains references before removing the aggregate. DPO indices are FIB indices. */
__clib_export int
mihomo_fakeip_route (bool add, u32 table_id, ip4_address_t base, u8 len)
{
  u32 fib = fib_table_find (FIB_PROTOCOL_IP4, table_id);
  if (!table_id || fib == ~0 || len < 15 || len > 29 ||
      (base.as_u32 & ip4_main.fib_masks[len]) != base.as_u32)
    return VNET_API_ERROR_INVALID_VALUE;
  vec_validate (mihomo_fakeip_routes, fib);
  mihomo_fakeip_route_t *route = &mihomo_fakeip_routes[fib];
  if (route->len && (route->len != len || route->base.as_u32 != base.as_u32))
    return VNET_API_ERROR_RSRC_IN_USE;
  if (!!route->len == add)
    return 0;

  fib_prefix_t prefix = { .fp_proto = FIB_PROTOCOL_IP4, .fp_addr.ip4 = base, .fp_len = len };
  if (add)
    {
      mihomo_rule_t *rule;
      pool_foreach (rule, mihomo_main.rules)
	if (rule->key.table_id == table_id && rule->key.len >= len &&
	    (rule->key.address.as_u32 & ip4_main.fib_masks[len]) == base.as_u32)
	  return VNET_API_ERROR_RSRC_IN_USE;

      fib_table_lock (fib, FIB_PROTOCOL_IP4, mihomo_main.source);
      *route = (mihomo_fakeip_route_t){ .base = base, .len = len, .generation = ++generation };
      mihomo_flow_configure_fib (fib, table_id);
      dpo_id_t dpo = DPO_INVALID;
      dpo_set (&dpo, mihomo_fakeip_type, DPO_PROTO_IP4, fib);
      fib_table_entry_special_dpo_update (fib, &prefix, mihomo_main.source,
					  FIB_ENTRY_FLAG_EXCLUSIVE, &dpo);
      dpo_reset (&dpo);
    }
  else
    {
      *route = (mihomo_fakeip_route_t){};
      fib_table_entry_special_remove (fib, &prefix, mihomo_main.source);
      fib_table_unlock (fib, FIB_PROTOCOL_IP4, mihomo_main.source);
    }
  vnet_sw_interface_t *si;
  pool_foreach (si, vnet_get_main ()->interface_main.sw_interfaces)
    if (si->sw_if_index < vec_len (ip4_main.fib_index_by_sw_if_index) &&
	ip4_main.fib_index_by_sw_if_index[si->sw_if_index] == fib)
      set_return_feature (si->sw_if_index, add);
  return 0;
}

static bool
valid_packet (vlib_buffer_t *b)
{
  ip4_header_t *ip = vlib_buffer_get_current (b);
  return b->current_length >= sizeof (*ip) && !ip4_is_fragment (ip) &&
	 (ip->protocol == IP_PROTOCOL_TCP || ip->protocol == IP_PROTOCOL_UDP) &&
	 mihomo_valid_transport (b, ip);
}

static void
to_owner (vlib_buffer_t *b, u32 fib)
{
  mihomo_fib_config_t *config = &mihomo_main.config_by_fib[fib];
  b->flow_id = config->context_id;
  *mihomo_buffer (b) = (mihomo_buffer_opaque_t){
    .sfdp.tenant_index = config->tenant_index,
    .selected = mihomo_fakeip_routes[fib].generation,
    .source_type = mihomo_fakeip_type,
  };
}

VLIB_NODE_FN (mihomo_fakeip_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 *from = vlib_frame_vector_args (frame);
  u16 nexts[VLIB_FRAME_SIZE];
  vlib_buffer_t *buffers[VLIB_FRAME_SIZE + 4];
  vlib_get_buffers (vm, from, buffers, frame->n_vectors);
  vlib_buffers_prefetch_pad (buffers, frame->n_vectors, 4);
  for (u32 i = 0; i < frame->n_vectors; i++)
    {
      vlib_prefetch_buffer_header (buffers[i + 4], STORE);
      vlib_prefetch_buffer_data (buffers[i + 4], LOAD);
      vlib_buffer_t *b = buffers[i];
      u32 fib = vnet_buffer (b)->ip.adj_index[VLIB_TX];
      if (!mihomo_fakeip_enabled (fib) || !valid_packet (b) ||
	  mihomo_main.config_by_fib[fib].mode != MIHOMO_STATEFUL)
	{
	  b->error = node->errors[0];
	  nexts[i] = MIHOMO_NEXT_DROP;
	  continue;
	}
      to_owner (b, fib);
      nexts[i] = MIHOMO_NEXT_SFDP;
    }
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

/* Probe the existing SFDP table before any new destination policy. Only
   translated reverse hits skip the remaining unicast arc. */
VLIB_NODE_FN (mihomo_fakeip_return_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 *from = vlib_frame_vector_args (frame);
  u16 nexts[VLIB_FRAME_SIZE];
  vlib_buffer_t *buffers[VLIB_FRAME_SIZE + 4];
  vlib_get_buffers (vm, from, buffers, frame->n_vectors);
  vlib_buffers_prefetch_pad (buffers, frame->n_vectors, 4);
  for (u32 i = 0; i < frame->n_vectors; i++)
    {
      vlib_prefetch_buffer_header (buffers[i + 4], STORE);
      vlib_prefetch_buffer_data (buffers[i + 4], LOAD);
      vlib_buffer_t *b = buffers[i];
      u32 fib = vlib_buffer_get_ip4_fib_index (b);
      u32 next;
      vnet_feature_next (&next, b);
      if (mihomo_fakeip_enabled (fib))
	{
	  ip4_header_t *ip = vlib_buffer_get_current (b);
	  mihomo_fib_config_t *config = &mihomo_main.config_by_fib[fib];
	  if (mihomo_fakeip_conflict (fib, ip->dst_address, 32))
	    {
	      u32 lb = ip4_fib_forwarding_lookup (fib, &ip->dst_address);
	      if (load_balance_get_bucket (lb, 0)->dpoi_type != mihomo_fakeip_type)
		next = MIHOMO_NEXT_DROP;
	    }
	  else if (ip4_is_fragment (ip))
	    next = MIHOMO_NEXT_DROP;
	  else if (valid_packet (b) && mihomo_fakeip_reverse (b, config->context_id))
	    {
	      if (config->mode != MIHOMO_STATEFUL)
		next = MIHOMO_NEXT_DROP;
	      else
		{
		  to_owner (b, fib);
		  next = MIHOMO_NEXT_SFDP;
		}
	    }
	}
      if (next == MIHOMO_NEXT_DROP)
	b->error = node->errors[0];
      nexts[i] = next;
    }
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

static char *errors[] = { "Invalid Fake-IP transport or SFDP configuration" };

VLIB_REGISTER_NODE (mihomo_fakeip_node) = {
  .name = "mihomo-fakeip-ip4",
  .vector_size = sizeof (u32),
  .sibling_of = "mihomo-group-ip4",
  .n_errors = ARRAY_LEN (errors),
  .error_strings = errors,
};

VLIB_REGISTER_NODE (mihomo_fakeip_return_node) = {
  .name = "mihomo-fakeip-return",
  .n_errors = ARRAY_LEN (errors),
  .error_strings = errors,
  .vector_size = sizeof (u32),
  .n_next_nodes = MIHOMO_N_NEXT,
  .next_nodes = { [MIHOMO_NEXT_DROP] = "error-drop", [MIHOMO_NEXT_SFDP] = "sfdp-lookup-ip4" },
};

VNET_FEATURE_INIT (mihomo_fakeip_return, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "mihomo-fakeip-return",
  .runs_before = VNET_FEATURES ("ip4-lookup"),
};

static void
route_lock (dpo_id_t *dpo)
{
  /* The pool owns the FIB lock for the lifetime of the aggregate. */
}

static u8 *
format_route (u8 *s, va_list *args)
{
  return format (s, "mihomo-fakeip-dpo fib %u", va_arg (*args, index_t));
}

static clib_error_t *
fakeip_init (vlib_main_t *vm)
{
  static const dpo_vft_t vft = {
    .dv_lock = route_lock,
    .dv_unlock = route_lock,
    .dv_format = format_route,
  };
  static const char *const ip4_nodes[] = { "mihomo-fakeip-ip4", 0 };
  static const char *const *const nodes[DPO_PROTO_NUM] = { [DPO_PROTO_IP4] = ip4_nodes };
  mihomo_fakeip_type = dpo_register_new_type (&vft, nodes);
  ip4_table_bind_callback_t callback = { .function = table_bind };
  vec_add1 (ip4_main.table_bind_callbacks, callback);
  return 0;
}

VLIB_INIT_FUNCTION (fakeip_init) = { .runs_after = VLIB_INITS ("mihomo_init") };
