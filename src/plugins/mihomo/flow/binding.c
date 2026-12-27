/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo/flow/fakeip.h>
#include <mihomo/policy/domain.h>
#include <vlib/unix/plugin.h>
#include <vnet/ip/ip.h>
#include <vnet/sfdp/sfdp.h>
#include <vnet/sfdp/service.h>

/* The Session plugin owns its listener and a private direct connector.
   Existing intercepted flows retain this graph edge across sniff disable. */
__clib_export int
mihomo_sniff_prepare (void)
{
  if (mihomo_main.sniff_enabled)
    return 0;
  bool (*enabled) (u16, bool) =
    vlib_get_plugin_symbol ("mihomo_session_plugin.so", "mihomo_sniff_enabled");
  if (!enabled || !mihomo_main.session_get_dpo)
    return VNET_API_ERROR_UNSUPPORTED;
  dpo_id_t parent = DPO_INVALID;
  int rv = mihomo_main.session_get_dpo (&parent, (const u8 *) "");
  if (rv)
    return rv;
  dpo_stack (mihomo_main.group_type, DPO_PROTO_IP4, &mihomo_main.sniff_dpo, &parent);
  dpo_reset (&parent);
  mihomo_main.sniff_enabled = enabled;
  return 0;
}

SFDP_SERVICE_DEFINE (mihomo_output) = {
  .node_name = "mihomo-output-ip4",
  .runs_after = SFDP_SERVICES ("sfdp-drop", "sfdp-l4-lifecycle", "sfdp-tcp-check"),
  .runs_before = SFDP_SERVICES (0),
  .is_terminal = 1,
};

static void
mihomo_configure_tenant (u32 fib_index, u32 tenant_index)
{
  mihomo_fib_config_t *config = &mihomo_main.config_by_fib[fib_index];
  sfdp_tenant_t *tenant = sfdp_tenant_at_index (&sfdp_main, tenant_index);
  sfdp_bitmap_t forward = tenant->bitmaps[SFDP_FLOW_FORWARD];
  sfdp_bitmap_t reverse = tenant->bitmaps[SFDP_FLOW_REVERSE];
  sfdp_bitmap_t output = SFDP_SERVICE_MASK (mihomo_output);
  config->mode = MIHOMO_STATELESS;
  if (!((forward | reverse) & output))
    return;

  /* Only the L4 lifecycle service and its TCP check may precede output. */
  config->mode = MIHOMO_INVALID_CHAIN;
  uword *l4 = hash_get_mem (sfdp_service_main.service_index_by_name, "sfdp-l4-lifecycle");
  if (!l4 || tenant->context_id != tenant->tenant_id || forward != reverse ||
      forward != (output | (1ULL << *l4)))
    return;

  if (!mihomo_main.bindings)
    {
      mihomo_flow_binding_t empty = { .outbound = INDEX_INVALID };
      vec_validate_init_empty (mihomo_main.bindings, sfdp_num_sessions () - 1, empty);
    }
  if (mihomo_fakeip_enabled (fib_index))
    mihomo_fakeip_prepare ();
  config->context_id = tenant->context_id;
  config->tenant_index = tenant_index;
  config->mode = MIHOMO_STATEFUL;
}

/* FIB and SFDP configuration can arrive in either order. All configuration
   changes run under the control-plane worker barrier. */
void
mihomo_flow_configure_fib (u32 fib_index, u32 table_id)
{
  clib_bihash_kv_8_8_t kv = { .key = table_id };
  vec_validate (mihomo_main.config_by_fib, fib_index);
  mihomo_main.config_by_fib[fib_index].mode = MIHOMO_STATELESS;
  if (sfdp_main.init_done && !clib_bihash_search_inline_8_8 (&sfdp_main.tenant_idx_by_id, &kv))
    mihomo_configure_tenant (fib_index, kv.value);
}

static void
mihomo_services_changed (u32 tenant_index)
{
  sfdp_tenant_t *tenant = sfdp_tenant_at_index (&sfdp_main, tenant_index);
  u32 fib_index = fib_table_find (FIB_PROTOCOL_IP4, tenant->tenant_id);
  if (fib_index < vec_len (mihomo_main.config_by_fib))
    mihomo_configure_tenant (fib_index, tenant_index);
}

static void
mihomo_deleted_tenant (u32 tenant_index)
{
  sfdp_tenant_t *tenant = sfdp_tenant_at_index (&sfdp_main, tenant_index);
  u32 fib_index = fib_table_find (FIB_PROTOCOL_IP4, tenant->tenant_id);
  if (fib_index < vec_len (mihomo_main.config_by_fib))
    mihomo_main.config_by_fib[fib_index].mode = MIHOMO_STATELESS;
}

SFDP_REGISTER_TENANT_SERVICES_CALLBACK (mihomo_services) = { .fun = mihomo_services_changed };
SFDP_REGISTER_DELETED_TENANT_CALLBACK (mihomo_tenant) = { .fun = mihomo_deleted_tenant };

static u32
mihomo_deleted_sessions (const u32 *indices, u32 count)
{
  if (!mihomo_main.bindings)
    return count;
  for (u32 i = 0; i < count; i++)
    {
      sfdp_session_t *session = sfdp_session_at_index (indices[i]);
      mihomo_fakeip_cleanup (indices[i], session->owning_thread_index);
      mihomo_flow_binding_t *binding = &mihomo_main.bindings[indices[i]];
      binding->sniff_generation = 0;
      index_t *slot = &binding->outbound;
      if (*slot != INDEX_INVALID)
	{
	  vlib_decrement_simple_counter (&mihomo_main.flow_refs, session->owning_thread_index,
					 *slot, 1);
	  *slot = INDEX_INVALID;
	}
    }
  return count;
}

SFDP_REGISTER_DELETED_SESSIONS_CALLBACK (mihomo_sessions) = { .fun = mihomo_deleted_sessions };

VLIB_NODE_FN (mihomo_output_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 *from = vlib_frame_vector_args (frame);
  u16 nexts[VLIB_FRAME_SIZE];
  mihomo_fakeip_batch_t batch;
  batch.count = 0;
  bool compact = false;
  vlib_buffer_t *buffers[VLIB_FRAME_SIZE];
  vlib_get_buffers (vm, from, buffers, frame->n_vectors);
  for (u32 i = 0; i < frame->n_vectors; i++)
    {
      vlib_buffer_t *b = buffers[i];
      u32 index = sfdp_session_from_flow_index (b->flow_id);
      sfdp_session_t *session = sfdp_session_at_index (index);
      ASSERT (session->owning_thread_index == vm->thread_index);
      mihomo_buffer_opaque_t *metadata = mihomo_buffer (b);
      if (!mihomo_main.bindings || session->type != SFDP_SESSION_TYPE_IP4 ||
	  session->tenant_idx != sfdp_buffer (b)->tenant_index ||
	  (session->proto != IP_PROTOCOL_TCP && session->proto != IP_PROTOCOL_UDP))
	goto invalid;
      if (metadata->source_type == mihomo_fakeip_type)
	{
	  nexts[i] = mihomo_fakeip_output (vm, node, b, session, index, &batch, i);
	  if (nexts[i] == MIHOMO_NEXT_DROP)
	    goto invalid;
	  compact |= nexts[i] == MIHOMO_HELD;
	  if (batch.count == DOMAIN_FIB_BATCH_SIZE)
	    compact |= mihomo_fakeip_flush (vm, node, &batch, buffers, nexts);
	  continue;
	}
      if (metadata->source_type != mihomo_main.group_type || mihomo_fakeip_bound (index))
	goto invalid;
      mihomo_flow_binding_t *binding = &mihomo_main.bindings[index];
      index_t *slot = &binding->outbound;
      if (PREDICT_FALSE (*slot == INDEX_INVALID && !binding->sniff_generation))
	{
	  /* Never dereference a selection carried across a worker queue.
	     Handed-off packets use only the owner's existing binding. */
	  if (metadata->ingress_thread != vm->thread_index ||
	      pool_is_free_index (mihomo_main.outbounds, metadata->selected))
	    goto invalid;
	  ip4_header_t *ip = vlib_buffer_get_current (b);
	  domain_policy_t *policy = 0;
	  if (ip->protocol == IP_PROTOCOL_TCP && mihomo_main.sniff_enabled)
	    {
	      u32 table = session->keys[SFDP_SESSION_KEY_PRIMARY].key4.context_id;
	      policy = domain_policy_get (fib_table_find (FIB_PROTOCOL_IP4, table));
	    }
	  if (policy && mihomo_should_sniff (policy, ip, false))
	    {
	      binding->sniff_generation = policy->generation;
	      nexts[i] = mihomo_forward_outbound (vm, node, b, index, INDEX_INVALID);
	      continue;
	    }
	  *slot = metadata->selected;
	  vlib_increment_simple_counter (&mihomo_main.flow_refs, session->owning_thread_index,
					 *slot, 1);
	}
      index_t outbound = *slot;
      nexts[i] = mihomo_forward_outbound (vm, node, b, index, outbound);
      continue;

    invalid:
      b->error = node->errors[0];
      nexts[i] = MIHOMO_NEXT_DROP;
    }
  if (batch.count)
    compact |= mihomo_fakeip_flush (vm, node, &batch, buffers, nexts);
  u32 count = frame->n_vectors;
  if (compact)
    {
      count = 0;
      for (u32 i = 0; i < frame->n_vectors; i++)
	if (nexts[i] != MIHOMO_HELD)
	  {
	    from[count] = from[i];
	    nexts[count++] = nexts[i];
	  }
    }
  if (count)
    vlib_buffer_enqueue_to_next (vm, node, from, nexts, count);
  return frame->n_vectors;
}

static char *mihomo_output_errors[] = { "Invalid SFDP session or missing local selection" };

VLIB_REGISTER_NODE (mihomo_output_node) = {
  .n_errors = ARRAY_LEN (mihomo_output_errors),
  .error_strings = mihomo_output_errors,
  .name = "mihomo-output-ip4",
  .sibling_of = "mihomo-group-ip4",
  .format_trace = format_mihomo_trace,
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
};
