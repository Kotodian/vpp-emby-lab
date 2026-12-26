/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo/dpo/forward.h>
#include <vnet/ip/ip.h>
#include <vnet/tcp/tcp_packet.h>
#include <vnet/udp/udp_packet.h>
#include <vppinfra/bihash_24_8.h>
#include <vppinfra/llist.h>

typedef struct
{
  clib_bihash_kv_24_8_t kv;
  clib_llist_anchor_t link;
  f64 deadline;
  u32 outbound;
  bool first_direction;
} mihomo_flow_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  clib_bihash_24_8_t by_tuple;
  mihomo_flow_t *flows;
  u32 head;
  u64 created, forward, reverse, expired;
  u64 full, failed, fragments, malformed, stateless;
  u64 handed_off, congestion, stale;
} mihomo_flow_worker_t;

static struct
{
  mihomo_flow_worker_t *workers;
  u32 max_flows;
  u32 idle_timeout;
  u32 active;
  u32 queue;
} fm = { .max_flows = 4096, .idle_timeout = 60 };

extern vlib_node_registration_t mihomo_group_node;

static clib_error_t *
mihomo_config (vlib_main_t *vm, unformat_input_t *input)
{
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "max-flows %u", &fm.max_flows))
	{
	  if (!fm.max_flows || fm.max_flows > 1 << 24)
	    return clib_error_return (0, "max-flows must be in [1, 16777216]");
	}
      else if (unformat (input, "idle-timeout %u", &fm.idle_timeout))
	{
	  if (!fm.idle_timeout || fm.idle_timeout > 86400)
	    return clib_error_return (0, "idle-timeout must be in [1, 86400] seconds");
	}
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }
  return 0;
}

VLIB_CONFIG_FUNCTION (mihomo_config, "mihomo");

static clib_error_t *
mihomo_flow_init (vlib_main_t *vm)
{
  u32 workers = vlib_num_workers ();
  vec_validate_aligned (fm.workers, workers, CLIB_CACHE_LINE_BYTES);
  if (workers)
    fm.queue = vlib_handoff_alloc_queues (&(vlib_handoff_alloc_queues_args_t){
      .node_index = mihomo_group_node.index,
    });
  return 0;
}

VLIB_INIT_FUNCTION (mihomo_flow_init);

static void
flow_expire (mihomo_flow_worker_t *w, mihomo_flow_t *flow)
{
  int rv = clib_bihash_add_del_24_8 (&w->by_tuple, &flow->kv, 0);
  ALWAYS_ASSERT (rv == 0);
  clib_llist_remove (w->flows, link, flow);
  clib_atomic_fetch_sub_relax (&mihomo_main.outbounds[flow->outbound].flow_refs, 1);
  clib_llist_put (w->flows, flow);
  clib_atomic_fetch_sub_relax (&fm.active, 1);
  w->expired++;
}

/* One idle interval for both directions. Refresh moves the entry to the tail,
   so only the oldest entry needs a scheduled wakeup on this worker. */
static uword
flow_expire_node_fn (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  mihomo_flow_worker_t *w = &fm.workers[vm->thread_index];
  mihomo_flow_t *head = clib_llist_elt (w->flows, w->head);
  f64 now = vlib_time_now (vm);
  u32 budget = VLIB_FRAME_SIZE;

  while (!clib_llist_is_empty (w->flows, link, head))
    {
      mihomo_flow_t *flow = clib_llist_next (w->flows, link, head);
      if (flow->deadline > now || !budget)
	{
	  vlib_node_schedule (vm, node->node_index, clib_max (0., flow->deadline - now));
	  break;
	}
      flow_expire (w, flow);
      budget--;
    }
  return 0;
}

VLIB_REGISTER_NODE (mihomo_expire_node, static) = {
  .function = flow_expire_node_fn,
  .name = "mihomo-flow-expire",
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};

/* Store the two 48-bit endpoints in canonical order. Reversing the packet
   changes only direction, never its owner, deadline or outbound reference. */
static bool
flow_key (vlib_buffer_t *b, u32 table_id, clib_bihash_kv_24_8_t *kv, bool *direction)
{
  ip4_header_t *ip = vlib_buffer_get_current (b);
  u32 ihl = ip4_header_bytes (ip);
  u32 len = clib_net_to_host_u16 (ip->length);
  u32 min_l4 = ip->protocol == IP_PROTOCOL_TCP ? sizeof (tcp_header_t) : sizeof (udp_header_t);
  if (ihl < sizeof (*ip) || len < ihl + min_l4 || b->current_length < ihl + min_l4)
    return false;

  udp_header_t *ports = ip4_next_header (ip);
  if (ip->protocol == IP_PROTOCOL_TCP)
    {
      u32 bytes = tcp_header_bytes ((tcp_header_t *) ports);
      if (bytes < min_l4 || bytes > len - ihl)
	return false;
    }
  else if (clib_net_to_host_u16 (ports->length) != len - ihl)
    return false;

  u64 src = ((u64) ip->src_address.as_u32 << 16) | ports->src_port;
  u64 dst = ((u64) ip->dst_address.as_u32 << 16) | ports->dst_port;
  *direction = src > dst;
  kv->key[0] = clib_min (src, dst);
  kv->key[1] = clib_max (src, dst);
  kv->key[2] = ((u64) table_id << 8) | ip->protocol;
  return true;
}

static u32
flow_bind (vlib_main_t *vm, mihomo_flow_worker_t *w, clib_bihash_kv_24_8_t *kv, u64 hash,
	   bool direction, u32 selected, f64 now)
{
  mihomo_flow_t *flow = 0;
  if (!w->flows)
    {
      w->head = clib_llist_make_head (w->flows, link);
      clib_bihash_init2_24_8 (&(clib_bihash_init2_args_24_8_t){
	.h = &w->by_tuple,
	.name = "mihomo flows",
	.nbuckets = clib_max (16, fm.max_flows / clib_max (1, vlib_num_workers ()) / 4),
	.dont_add_to_all_bihash_list = 1,
      });
    }

  if (!clib_bihash_search_inline_with_hash_24_8 (&w->by_tuple, hash, kv))
    {
      flow = clib_llist_elt (w->flows, kv->value);
      if (flow->deadline <= now)
	{
	  flow_expire (w, flow);
	  flow = 0;
	}
    }

  if (flow)
    {
      if (flow->first_direction == direction)
	w->forward++;
      else
	w->reverse++;
      clib_llist_remove (w->flows, link, flow);
    }
  else
    {
      if (clib_atomic_fetch_add_relax (&fm.active, 1) >= fm.max_flows)
	{
	  clib_atomic_fetch_sub_relax (&fm.active, 1);
	  w->full++;
	  return ~0;
	}
      clib_llist_get (w->flows, flow);
      kv->value = clib_llist_entry_index (w->flows, flow);
      if (clib_bihash_add_del_with_hash_24_8 (&w->by_tuple, kv, hash, 1))
	{
	  clib_llist_put (w->flows, flow);
	  clib_atomic_fetch_sub_relax (&fm.active, 1);
	  w->failed++;
	  return ~0;
	}
      flow->kv = *kv;
      flow->outbound = selected;
      flow->first_direction = direction;
      clib_atomic_fetch_add_relax (&mihomo_main.outbounds[selected].flow_refs, 1);
      w->created++;
      if (!vlib_node_is_scheduled (vm, mihomo_expire_node.index))
	vlib_node_schedule (vm, mihomo_expire_node.index, fm.idle_timeout);
    }

  flow->deadline = now + fm.idle_timeout;
  clib_llist_add_tail (w->flows, link, flow, clib_llist_elt (w->flows, w->head));
  return flow->outbound;
}

static_always_inline u32
flow_resolve (vlib_main_t *vm, mihomo_flow_worker_t *w, vlib_buffer_t *b, f64 now, u16 *owner)
{
  mihomo_main_t *mm = &mihomo_main;
  u32 rule = vnet_buffer2 (b)->unused[0];
  u32 group = vnet_buffer (b)->ip.adj_index[VLIB_TX];
  ip4_header_t *ip = vlib_buffer_get_current (b);
  clib_bihash_kv_24_8_t kv;
  bool direction;

  *owner = vm->thread_index;
  if (PREDICT_FALSE (pool_is_free_index (mm->rules, rule) ||
		     mm->rules[rule].generation != vnet_buffer2 (b)->unused[1]))
    {
      w->stale++;
      return ~0;
    }
  if (PREDICT_FALSE (b->current_length < sizeof (*ip)))
    {
      w->malformed++;
      return ~0;
    }
  if (PREDICT_FALSE (ip4_is_fragment (ip)))
    {
      w->fragments++;
      return ~0;
    }
  if (ip->protocol != IP_PROTOCOL_TCP && ip->protocol != IP_PROTOCOL_UDP)
    {
      w->stateless++;
      return mm->groups[group].selected;
    }
  if (PREDICT_FALSE (!flow_key (b, mm->rules[rule].key.table_id, &kv, &direction)))
    {
      w->malformed++;
      return ~0;
    }

  u64 hash = clib_bihash_hash_24_8 (&kv);
  u32 workers = vlib_num_workers ();
  if (workers)
    *owner = vlib_get_worker_thread_index ((hash >> 16) % workers);
  if (*owner != vm->thread_index)
    return ~0;
  return flow_bind (vm, w, &kv, hash, direction, mm->groups[group].selected, now);
}

uword
mihomo_flow_forward (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  mihomo_flow_worker_t *w = &fm.workers[vm->thread_index];
  u32 *from = vlib_frame_vector_args (frame);
  u32 local[VLIB_FRAME_SIZE], remote[VLIB_FRAME_SIZE];
  u16 nexts[VLIB_FRAME_SIZE], owners[VLIB_FRAME_SIZE];
  u32 n_local = 0, n_remote = 0;
  f64 now = vlib_time_now (vm);

  for (u32 i = 0; i < frame->n_vectors; i++)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, from[i]);
      u32 group = vnet_buffer (b)->ip.adj_index[VLIB_TX];
      u16 owner;
      u32 outbound = flow_resolve (vm, w, b, now, &owner);
      if (owner != vm->thread_index)
	{
	  remote[n_remote] = from[i];
	  owners[n_remote++] = owner;
	  continue;
	}

      mihomo_trace (vm, node, b, group, outbound);
      local[n_local] = from[i];
      if (outbound == ~0)
	{
	  vnet_buffer (b)->ip.adj_index[VLIB_TX] = 0;
	  nexts[n_local++] = 0;
	}
      else
	{
	  const dpo_id_t *next = &mihomo_main.outbounds[outbound].dpo;
	  vnet_buffer (b)->ip.adj_index[VLIB_TX] = next->dpoi_index;
	  nexts[n_local++] = next->dpoi_next_node;
	}
    }

  if (n_remote)
    {
      u32 sent = vlib_buffer_enqueue_to_thread (vm, node, fm.queue, remote, owners, n_remote);
      w->handed_off += sent;
      w->congestion += n_remote - sent;
    }
  if (n_local)
    vlib_buffer_enqueue_to_next (vm, node, local, nexts, n_local);
  return frame->n_vectors;
}

static clib_error_t *
show_mihomo_flows (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  mihomo_flow_worker_t *w;
  mihomo_outbound_t *ob;
  vlib_cli_output (vm, "active %u limit %u idle-timeout %u seconds", fm.active, fm.max_flows,
		   fm.idle_timeout);
  vec_foreach (w, fm.workers)
    {
      vlib_cli_output (vm,
		       "thread %u active %u created %llu forward %llu reverse %llu expired %llu",
		       (u32) (w - fm.workers), w->flows ? pool_elts (w->flows) - 1 : 0, w->created,
		       w->forward, w->reverse, w->expired);
      vlib_cli_output (vm,
		       "  full %llu failed %llu fragments %llu malformed %llu stateless %llu "
		       "handoff %llu congestion %llu stale %llu",
		       w->full, w->failed, w->fragments, w->malformed, w->stateless, w->handed_off,
		       w->congestion, w->stale);
    }
  pool_foreach (ob, mihomo_main.outbounds)
    vlib_cli_output (vm, "outbound %s refs %u", ob->name, ob->flow_refs);
  return 0;
}

VLIB_CLI_COMMAND (show_mihomo_flows_command, static) = {
  .path = "show mihomo flows",
  .short_help = "show mihomo flows",
  .function = show_mihomo_flows,
};
