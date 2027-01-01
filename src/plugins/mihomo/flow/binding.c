/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo/flow/fakeip.h>
#include <mihomo/proxy/pair.h>
#include <mihomo/flow/connections.h>
#include <mihomo/policy/domain.h>
#include <vnet/ip/ip.h>
#include <vnet/sfdp/sfdp.h>
#include <vnet/sfdp/service.h>

/* The proxy owns its listener and a private direct connector.
   Existing intercepted flows retain this graph edge across sniff disable. */
__clib_export int
mihomo_sniff_prepare (void)
{
  if (dpo_id_is_valid (&mihomo_main.sniff_dpo))
    return 0;
  dpo_id_t parent = DPO_INVALID;
  int rv = mihomo_session_get_dpo_by_name (&parent, (const u8 *) "");
  if (rv)
    return rv;
  mihomo_flow_workers_init ();
  dpo_stack (mihomo_main.group_type, DPO_PROTO_IP4, &mihomo_main.sniff_dpo, &parent);
  dpo_reset (&parent);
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

  if (!mihomo_connection_owners)
    mihomo_connections_init (sfdp_num_sessions ());
  if (!mihomo_generation (tenant_index))
    {
      vec_validate (mihomo_main.tenant_generation, tenant_index);
      if (!++mihomo_main.generation)
	++mihomo_main.generation;
      mihomo_main.tenant_generation[tenant_index] = mihomo_main.generation;
    }
  if (mihomo_fakeip_enabled (fib_index))
    mihomo_fakeip_prepare ();
  if (!mihomo_main.traffic.counters ||
      vlib_combined_counter_n_counters (&mihomo_main.traffic) <= 2 * tenant_index + 1)
    vlib_validate_combined_counter (&mihomo_main.traffic, 2 * tenant_index + 1);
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
  if (mihomo_generation (tenant_index) &&
      (fib_index >= vec_len (mihomo_main.config_by_fib) ||
       mihomo_main.config_by_fib[fib_index].mode != MIHOMO_STATEFUL))
    {
      mihomo_main.tenant_generation[tenant_index] = 0;
      mihomo_connections_drain ();
    }
}

static void
mihomo_deleted_tenant (u32 tenant_index)
{
  if (mihomo_generation (tenant_index))
    mihomo_main.tenant_generation[tenant_index] = 0;
  if (mihomo_main.traffic.counters &&
      vlib_combined_counter_n_counters (&mihomo_main.traffic) > 2 * tenant_index + 1)
    {
      vlib_zero_combined_counter (&mihomo_main.traffic, 2 * tenant_index);
      vlib_zero_combined_counter (&mihomo_main.traffic, 2 * tenant_index + 1);
    }
  sfdp_tenant_t *tenant = sfdp_tenant_at_index (&sfdp_main, tenant_index);
  u32 fib_index = fib_table_find (FIB_PROTOCOL_IP4, tenant->tenant_id);
  if (fib_index < vec_len (mihomo_main.config_by_fib))
    mihomo_main.config_by_fib[fib_index].mode = MIHOMO_STATELESS;
}

SFDP_REGISTER_TENANT_SERVICES_CALLBACK (mihomo_services) = { .fun = mihomo_services_changed };
SFDP_REGISTER_DELETED_TENANT_CALLBACK (mihomo_tenant) = { .fun = mihomo_deleted_tenant };

/* Only a held lease makes the rest of the Fake-IP fields live. Reverse
   lookups can still be testing the publication word on another worker. */
static_always_inline void
mihomo_flow_init (mihomo_session_opaque_t *flow, u32 generation)
{
  flow->binding = (mihomo_flow_binding_t) { .outbound = INDEX_INVALID };
  flow->pair_index = 0;
  flow->generation = generation;
  flow->fakeip.handle = 0;
  __atomic_store_n (&flow->fakeip.published, 0, __ATOMIC_RELEASE);
}

static u32
mihomo_deleted_sessions (const u32 *indices, u32 count)
{
  if (!mihomo_connection_owners)
    return count;
  /* SFDP dispatches expiry on the owner. The owner bitmap also excludes
     unbound sessions and sessions admitted by unrelated services. */
  u32 owner = vlib_get_thread_index ();
  uword *active = mihomo_connection_owners[owner].active;
  for (u32 i = 0; i < count; i++)
    {
      if (i + 8 < count && clib_bitmap_get_no_check (active, indices[i + 8]))
	clib_prefetch_store (mihomo_flow (indices[i + 8]));
      u32 index = indices[i];
      if (!mihomo_connection_set (owner, index, false))
	continue;
      ASSERT (sfdp_session_at_index (index)->owning_thread_index == owner);
      mihomo_session_opaque_t *flow = mihomo_flow (index);
      if (flow->pair_index)
	pair_detach (flow->pair_index);
      if (flow->fakeip.handle)
	mihomo_fakeip_cleanup (index, owner);
      if (flow->binding.sniff_slot)
	mihomo_sniff_unlink (index, owner);
      if (flow->binding.outbound != INDEX_INVALID)
	vlib_decrement_simple_counter (&mihomo_main.flow_refs, owner, flow->binding.outbound, 1);
      flow->binding = (mihomo_flow_binding_t) { .outbound = INDEX_INVALID };
      flow->generation = 0;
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
  batch.needs_lookup = false;
  batch.valid = 0;
  bool compact = false;
  vlib_buffer_t *buffers[VLIB_FRAME_SIZE];
  /* The worker barrier keeps tenant activation and the owner bitmap
     stable for the frame. An unrelated SFDP tenant may arrive first. */
  const u32 *generations = mihomo_main.tenant_generation;
  u32 n_tenants = vec_len (generations);
  u32 owner = vm->thread_index;
  uword *active = n_tenants ? mihomo_connection_owners[owner].active : 0;
  vlib_get_buffers (vm, from, buffers, frame->n_vectors);
  for (u32 i = 0; i < frame->n_vectors; i++)
    {
      vlib_buffer_t *b = buffers[i];
      u32 index = sfdp_session_from_flow_index (b->flow_id);
      sfdp_session_t *session = sfdp_session_at_index (index);
      ASSERT (session->owning_thread_index == vm->thread_index);
      mihomo_buffer_opaque_t *metadata = mihomo_buffer (b);
      u32 tenant = session->tenant_idx;
      if (PREDICT_FALSE (tenant >= n_tenants || tenant != sfdp_buffer (b)->tenant_index ||
			 (metadata->source_type != mihomo_main.group_type &&
			  metadata->source_type != mihomo_fakeip_type)))
	goto invalid;

      u32 generation = generations[tenant];
      if (PREDICT_FALSE (!generation))
	goto invalid;
      mihomo_session_opaque_t *flow = mihomo_session (session);
      if (PREDICT_FALSE (!clib_bitmap_get_no_check (active, index)))
	{
	  /* Type and protocol are fixed for the lifetime of the SFDP slot.
	     Validate before claiming even a pre-existing session. */
	  if (session->type != SFDP_SESSION_TYPE_IP4 ||
	      (session->proto != IP_PROTOCOL_TCP && session->proto != IP_PROTOCOL_UDP))
	    goto invalid;
	  mihomo_connection_set (owner, index, true);
	  mihomo_flow_init (flow, generation);
	}
      else if (PREDICT_FALSE (flow->generation != generation))
	goto invalid;

      u32 counter = 2 * tenant + (b->flow_id & 1);
      ASSERT (counter < vec_len (mihomo_main.traffic.counters[owner]));
      vlib_increment_combined_counter (&mihomo_main.traffic, owner, counter, 1,
				       vlib_buffer_length_in_chain (vm, b));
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
      if (flow->fakeip.handle)
	goto invalid;
      mihomo_flow_binding_t *binding = &flow->binding;
      index_t *slot = &binding->outbound;
      if (PREDICT_FALSE (*slot == INDEX_INVALID && !binding->sniff_slot))
	{
	  /* Never dereference a selection carried across a worker queue.
	     Handed-off packets use only the owner's existing binding. */
	  if (metadata->ingress_thread != vm->thread_index ||
	      pool_is_free_index (mihomo_main.groups, metadata->group_index))
	    goto invalid;
	  ip4_header_t *ip = vlib_buffer_get_current (b);
	  u32 table = session->keys[SFDP_SESSION_KEY_PRIMARY].key4.context_id;
	  domain_policy_t *policy =
	    domain_by_fib ? domain_policy_get (fib_table_find (FIB_PROTOCOL_IP4, table)) : 0;
	  if (policy && dpo_id_is_valid (&mihomo_main.sniff_dpo) &&
	      mihomo_should_sniff (policy, index, ip, 0))
	    {
	      mihomo_sniff_wait (index, policy->fib);
	      nexts[i] = mihomo_forward_outbound (vm, node, b, index, INDEX_INVALID);
	      continue;
	    }
	  if (policy && policy->ends)
	    {
	      u32 rank =
		domain_evaluate (policy, index, policy->fallback, 0, ip->dst_address, false, true);
	      index_t rule = domain_rule (policy, rank);
	      if (rule == INDEX_INVALID)
		goto invalid;
	      *slot = mihomo_rule_pick (rule, ip->dst_address, true);
	    }
	  else
	    *slot = mihomo_group_pick (metadata->group_index, ip->dst_address, true, false);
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
