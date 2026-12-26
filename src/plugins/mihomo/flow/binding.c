/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo/dpo/forward.h>
#include <vnet/ip/ip.h>
#include <vnet/fib/ip4_fib.h>
#include <vnet/dpo/load_balance.h>
#include <vnet/sfdp/sfdp.h>
#include <vnet/sfdp/service.h>
#include <vnet/tcp/tcp_packet.h>
#include <vnet/udp/udp_packet.h>

SFDP_SERVICE_DEFINE (mihomo_output) = {
  .node_name = "mihomo-output-ip4",
  .runs_after = SFDP_SERVICES ("sfdp-drop", "sfdp-l4-lifecycle", "sfdp-tcp-check"),
  .runs_before = SFDP_SERVICES (0),
  .is_terminal = 1,
};

/* One slot per SFDP session, written only by its owner. Zero means unbound. */
static u32 *outbound_plus_one;

static void
mihomo_new_tenant (u32 tenant_index)
{
  if (!outbound_plus_one)
    vec_validate (outbound_plus_one, sfdp_num_sessions () - 1);
}

SFDP_REGISTER_NEW_TENANT_CALLBACK (mihomo_tenant) = { .fun = mihomo_new_tenant };

static u32
mihomo_deleted_sessions (const u32 *indices, u32 count)
{
  for (u32 i = 0; i < count; i++)
    {
      u32 *slot = &outbound_plus_one[indices[i]];
      if (*slot)
	{
	  clib_atomic_fetch_sub_relax (&mihomo_main.outbounds[*slot - 1].flow_refs, 1);
	  *slot = 0;
	}
    }
  return count;
}

SFDP_REGISTER_DELETED_SESSIONS_CALLBACK (mihomo_sessions) = { .fun = mihomo_deleted_sessions };

static bool
valid_transport (vlib_buffer_t *b, ip4_header_t *ip)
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

static u16
mihomo_group_next (vlib_buffer_t *b, mihomo_group_t *group)
{
  ip4_header_t *ip = vlib_buffer_get_current (b);
  if (PREDICT_FALSE (b->current_length < sizeof (*ip) || ip4_is_fragment (ip)))
    return MIHOMO_NEXT_DROP;
  if (ip->protocol != IP_PROTOCOL_TCP && ip->protocol != IP_PROTOCOL_UDP)
    goto stateless;
  if (PREDICT_FALSE (!valid_transport (b, ip)))
    return MIHOMO_NEXT_DROP;
  if (!sfdp_main.init_done)
    goto stateless;

  u32 table_id = fib_table_get_table_id (vnet_buffer (b)->ip.fib_index, FIB_PROTOCOL_IP4);
  clib_bihash_kv_8_8_t kv = { .key = table_id };
  if (clib_bihash_search_inline_8_8 (&sfdp_main.tenant_idx_by_id, &kv))
    goto stateless;

  sfdp_tenant_t *tenant = sfdp_tenant_at_index (&sfdp_main, kv.value);
  sfdp_bitmap_t forward = tenant->bitmaps[SFDP_FLOW_FORWARD];
  sfdp_bitmap_t reverse = tenant->bitmaps[SFDP_FLOW_REVERSE];
  sfdp_bitmap_t mask = SFDP_SERVICE_MASK (mihomo_output);
  if (!((forward | reverse) & mask))
    goto stateless;
  if (tenant->context_id != table_id || !(forward & reverse & mask))
    return MIHOMO_NEXT_DROP;

  b->flow_id = tenant->context_id;
  *sfdp_buffer (b) = (sfdp_buffer_opaque_t){ .tenant_index = kv.value };
  return MIHOMO_NEXT_SFDP;

stateless:
  /* No matching SFDP service: use the ordinary group DPO. */
  vnet_buffer (b)->ip.adj_index[VLIB_TX] = group->next.dpoi_index;
  return group->next.dpoi_next_node;
}

uword
mihomo_flow_forward (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 *from = vlib_frame_vector_args (frame);
  u16 nexts[VLIB_FRAME_SIZE];
  for (u32 i = 0; i < frame->n_vectors; i++)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, from[i]);
      u32 index = vnet_buffer (b)->ip.adj_index[VLIB_TX];
      mihomo_group_t *group = &mihomo_main.groups[index];
      mihomo_trace (vm, node, b, index, group->selected);
      nexts[i] = mihomo_group_next (b, group);
    }
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

/* Resolve the current exclusive policy on first use, after any SFDP handoff.
   No pool index is carried across a worker queue. */
static u32
mihomo_bind (vlib_buffer_t *b, u32 *slot)
{
  sfdp_tenant_t *tenant = sfdp_tenant_at_index (&sfdp_main, sfdp_buffer (b)->tenant_index);
  u32 fib = fib_table_find (FIB_PROTOCOL_IP4, tenant->tenant_id);
  if (fib == ~0)
    return ~0;
  ip4_header_t *ip = vlib_buffer_get_current (b);
  index_t lb = ip4_fib_forwarding_lookup (fib, &ip->dst_address);
  const dpo_id_t *dpo = load_balance_get_bucket (lb, 0);
  if (dpo->dpoi_type != mihomo_main.rule_type)
    return ~0;
  mihomo_rule_t *rule = &mihomo_main.rules[dpo->dpoi_index];
  u32 outbound = mihomo_main.groups[rule->next.dpoi_index].selected;
  clib_atomic_fetch_add_relax (&mihomo_main.outbounds[outbound].flow_refs, 1);
  *slot = outbound + 1;
  return outbound;
}

VLIB_NODE_FN (mihomo_output_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 *from = vlib_frame_vector_args (frame);
  u16 nexts[VLIB_FRAME_SIZE];
  for (u32 i = 0; i < frame->n_vectors; i++)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, from[i]);
      u32 index = sfdp_session_from_flow_index (b->flow_id);
      sfdp_session_t *session = sfdp_session_at_index (index);
      ASSERT (session->owning_thread_index == vm->thread_index);
      nexts[i] = MIHOMO_NEXT_DROP;
      if (session->type != SFDP_SESSION_TYPE_IP4 ||
	  session->tenant_idx != sfdp_buffer (b)->tenant_index ||
	  (session->proto != IP_PROTOCOL_TCP && session->proto != IP_PROTOCOL_UDP))
	continue;
      u32 *slot = &outbound_plus_one[index];
      u32 outbound = *slot ? *slot - 1 : mihomo_bind (b, slot);
      mihomo_trace (vm, node, b, index, outbound);
      if (outbound == ~0)
	continue;
      const dpo_id_t *next = &mihomo_main.outbounds[outbound].dpo;
      /* SFDP and ip share the primary buffer opaque union. */
      vnet_buffer (b)->ip.adj_index[VLIB_RX] = ~0;
      vnet_buffer (b)->ip.adj_index[VLIB_TX] = next->dpoi_index;
      vnet_buffer (b)->ip.flow_hash = 0;
      vnet_buffer (b)->ip.fib_index = 0;
      nexts[i] = next->dpoi_next_node;
    }
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (mihomo_output_node) = {
  .name = "mihomo-output-ip4",
  .sibling_of = "mihomo-group-ip4",
  .format_trace = format_mihomo_trace,
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
};

static clib_error_t *
show_mihomo_flows (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  mihomo_outbound_t *ob;
  pool_foreach (ob, mihomo_main.outbounds)
    vlib_cli_output (vm, "outbound %s refs %u", ob->name, ob->flow_refs);
  return 0;
}

VLIB_CLI_COMMAND (show_mihomo_flows_command, static) = {
  .path = "show mihomo flows",
  .short_help = "show mihomo flows",
  .function = show_mihomo_flows,
};
