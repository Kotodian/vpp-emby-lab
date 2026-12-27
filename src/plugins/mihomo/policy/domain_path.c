/* SPDX-License-Identifier: Apache-2.0 */
#include <mihomo/policy/domain.h>
#include <vnet/fib/fib_path_list.h>

static fib_node_type_t table_type;

static fib_node_t *
get_node (fib_node_index_t index)
{
  return &pool_elt_at_index (domain_tables, index)->node;
}

static void
last_lock (fib_node_t *node)
{
  fib_node_deinit (node);
}

static fib_node_back_walk_rc_t
restack (fib_node_t *node, fib_node_back_walk_ctx_t *ctx)
{
  domain_table_t *p = (void *) ((u8 *) node - STRUCT_OFFSET_OF (domain_table_t, node));
  domain_target_t *target;
  vec_foreach (target, p->targets)
    {
      dpo_id_t parent = DPO_INVALID;
      fib_path_list_contribute_forwarding (target->list, FIB_FORW_CHAIN_TYPE_UNICAST_IP4,
					   FIB_PATH_LIST_FWD_FLAG_COLLAPSE, &parent);
      dpo_copy (&target->rule, &parent);
      dpo_reset (&parent);
    }
  return FIB_NODE_BACK_WALK_CONTINUE;
}

/* One path-list per distinct target in a table. The path owns the
   rule, which in turn owns the group. No reverse reference from a rule. */
void
domain_bind_paths (domain_table_t *p)
{
  fib_node_init (&p->node, table_type);
  fib_node_lock (&p->node);
  fib_route_path_t *routes = 0;
  vec_validate (routes, 0);
  routes[0].frp_proto = DPO_PROTO_IP4;
  routes[0].frp_weight = 1;
  routes[0].frp_flags = FIB_ROUTE_PATH_EXCLUSIVE;
  mihomo_rule_key_t key = { .len = MIHOMO_DOMAIN_RULE };
  uword *seen = 0;
  index_t *group;
  vec_foreach (group, p->paths)
    {
      uword *existing = hash_get (seen, *group);
      if (existing)
	{
	  *group = *existing;
	  continue;
	}
      mihomo_rule_create (key, *group, &routes[0].dpo);
      domain_target_t target = { .rule = DPO_INVALID };
      target.list =
	fib_path_list_create (FIB_PATH_LIST_FLAG_EXCLUSIVE | FIB_PATH_LIST_FLAG_NO_URPF, routes);
      dpo_reset (&routes[0].dpo);
      target.sibling = fib_path_list_child_add (target.list, table_type, p - domain_tables);
      hash_set (seen, *group, vec_len (p->targets));
      *group = vec_len (p->targets);
      vec_add1 (p->targets, target);
    }
  vec_free (routes);
  hash_free (seen);
  restack (&p->node, 0);
}

void
domain_unbind_paths (domain_table_t *p)
{
  domain_target_t *target;
  vec_foreach (target, p->targets)
    {
      fib_path_list_child_remove (target->list, target->sibling);
      dpo_reset (&target->rule);
    }
  vec_free (p->targets);
  fib_node_unlock (&p->node);
}

static clib_error_t *
domain_path_init (vlib_main_t *vm)
{
  static const fib_node_vft_t vft = {
    .fnv_get = get_node,
    .fnv_last_lock = last_lock,
    .fnv_back_walk = restack,
  };
  table_type = fib_node_register_new_type ("mihomo-domain", &vft);
  return 0;
}
VLIB_INIT_FUNCTION (domain_path_init) = { .runs_after = VLIB_INITS ("fib_module_init") };
