/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo/flow/fakeip.h>
#include <mihomo/policy/domain.h>
#include <vnet/dpo/load_balance.h>
#include <vnet/fib/ip4_fib.h>
#include <vnet/sfdp/sfdp_funcs.h>

typedef struct
{
  u32 deadline_ms;
  u32 buffer;
  u32 session;
  ip4_address_t address;
  bool cancelled;
  u32 rank;
  u16 tenant;
  u16 prev, next;
  u16 slot : 13, resolver : 3;
  u64 session_id;
} pending_t;

typedef struct
{
  u32 session, fib;
} sniff_waiter_t;

/* One-based circular links keep a FIFO per pending UDP flow. The
   aggregate limit across all such flows is one frame per owner. */
typedef struct
{
  u32 buffer;
  u16 next;
} datagram_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cache0);
  pending_t *requests;
  u64 *nested_matches;
  sniff_waiter_t *sniffers;
  u16 *heads;
  datagram_t *datagrams;
  u16 ready, dispatch;
} worker_t;

/* Session-indexed bindings are compact. Pending slots and their allocator
   are private to one worker, so no two workers share a writable pool. */
STATIC_ASSERT_SIZEOF (mihomo_fakeip_binding_t, 32);
STATIC_ASSERT (VLIB_FRAME_SIZE < (1 << 12), "one-based pending slot");
STATIC_ASSERT_OFFSET_OF (mihomo_fakeip_binding_t, published, 24);
STATIC_ASSERT_SIZEOF (pending_t, 40);
STATIC_ASSERT_OFFSET_OF (pending_t, session, 8);
STATIC_ASSERT_OFFSET_OF (pending_t, cancelled, 16);
STATIC_ASSERT_OFFSET_OF (pending_t, rank, 20);
STATIC_ASSERT_SIZEOF (worker_t, CLIB_CACHE_LINE_BYTES);
STATIC_ASSERT_OFFSET_OF (worker_t, requests, 0);

static worker_t *workers;

/* A flow uses the sniff DPO until SFDP deletion. Only undecided flows
   own a waiter. A completed or withdrawn waiter leaves no policy reference. */
void
mihomo_flow_workers_init (void)
{
  if (!workers)
    vec_validate_aligned (workers, vlib_get_n_threads () - 1, CLIB_CACHE_LINE_BYTES);
}

void
mihomo_sniff_wait (u32 index, u32 fib)
{
  worker_t *worker = workers + vlib_get_thread_index ();
  sniff_waiter_t *waiter;
  pool_get (worker->sniffers, waiter);
  *waiter = (sniff_waiter_t){ .session = index, .fib = fib };
  mihomo_flow (index)->binding.sniff_slot = 1 + (waiter - worker->sniffers);
}

void
mihomo_sniff_unlink (u32 index, clib_thread_index_t owner)
{
  mihomo_flow_binding_t *b = &mihomo_flow (index)->binding;
  if (b->sniff_slot && b->sniff_slot != INDEX_INVALID)
    pool_put_index (workers[owner].sniffers, b->sniff_slot - 1);
  b->sniff_slot = INDEX_INVALID;
}

void
mihomo_fakeip_prepare (void)
{
  mihomo_flow_workers_init ();
  if (workers[0].requests)
    return;
  worker_t *worker;
  vec_foreach (worker, workers)
    {
      _pool_init_fixed ((void **) &worker->requests, sizeof (pending_t), VLIB_FRAME_SIZE,
			CLIB_CACHE_LINE_BYTES);
      pool_init_fixed (worker->datagrams, VLIB_FRAME_SIZE);
      vec_validate_aligned (worker->nested_matches, VLIB_FRAME_SIZE - 1, CLIB_CACHE_LINE_BYTES);
      vec_validate_aligned (worker->heads, DNS_MAX_CAPACITY - 1, CLIB_CACHE_LINE_BYTES);
    }
}

/* Called once on the SFDP owner while reserving a packet stream.
   The client tuple still holds the synthetic destination for replies. */
__clib_export ip4_address_t
mihomo_fakeip_udp_target (u32 index, ip4_address_t dst)
{
  return mihomo_fakeip_bound (index) ? mihomo_flow (index)->fakeip.real : dst;
}

__clib_export int
mihomo_fakeip_flow_domain (u32 flow_index, char *name)
{
  u32 index = sfdp_session_from_flow_index (flow_index);
  if (!name || !mihomo_main.dns || index >= sfdp_num_sessions () ||
      !mihomo_flow (index)->fakeip.handle)
    return -1;
  return mihomo_main.dns->held_name (mihomo_flow (index)->fakeip.handle, name);
}

/* One-based links allow cancellation from either list in constant time.
   The owner detaches the entire result before DNS can reuse its slot. */
#define READY_SLOT 8191
STATIC_ASSERT (DNS_MAX_CAPACITY <= READY_SLOT, "DNS slot overflow");
STATIC_ASSERT (DNS_MAX_RESOLVERS <= 8, "resolver overflow");
extern vlib_node_registration_t mihomo_fakeip_sched_node;

static_always_inline void
link_waiter (worker_t *w, pending_t *p, u16 slot)
{
  u16 *head = slot == READY_SLOT ? &w->ready : &w->heads[slot];
  u16 link = 1 + (p - w->requests);
  p->slot = slot;
  p->prev = 0;
  p->next = *head;
  if (*head)
    w->requests[*head - 1].prev = link;
  *head = link;
}

static_always_inline void
unlink_waiter (worker_t *w, pending_t *p)
{
  if (p->prev)
    w->requests[p->prev - 1].next = p->next;
  else if (p->slot == READY_SLOT)
    w->ready = p->next;
  else
    w->heads[p->slot] = p->next;
  if (p->next)
    w->requests[p->next - 1].prev = p->prev;
}

void
mihomo_fakeip_slot_done (u32 thread, u32 slot, ip4_address_t address)
{
  if (!workers)
    return;
  worker_t *w = &workers[thread];
  if (!w->heads || !w->heads[slot])
    return;
  while (w->heads[slot])
    {
      pending_t *p = pool_elt_at_index (w->requests, w->heads[slot] - 1);
      unlink_waiter (w, p);
      p->address = address;
      link_waiter (w, p, READY_SLOT);
    }
  vlib_node_set_interrupt_pending (vlib_get_main_by_index (thread), mihomo_fakeip_sched_node.index);
}

/* Called under the policy publication barrier. Remove outstanding
   decisions before the old FIB and its rank arrays can be recycled. */
void
mihomo_policy_invalidate (u32 fib)
{
  worker_t *w;
  vec_foreach (w, workers)
    {
      sniff_waiter_t *waiter;
      pool_foreach (waiter, w->sniffers)
	if (waiter->fib == fib)
	  mihomo_sniff_unlink (waiter->session, w - workers);
      pending_t *p;
      pool_foreach (p, w->requests)
	if (mihomo_flow (p->session)->fakeip.fib == fib)
	  {
	    p->cancelled = true;
	    if (p->slot != READY_SLOT)
	      {
		unlink_waiter (w, p);
		link_waiter (w, p, READY_SLOT);
	      }
	  }
      if (w->ready)
	vlib_node_set_interrupt_pending (vlib_get_main_by_index (w - workers),
					 mihomo_fakeip_sched_node.index);
    }
}

/* A configuration barrier can invalidate already queued results too. */
void
mihomo_fakeip_slots_flush (u8 changed)
{
  worker_t *w;
  vec_foreach (w, workers)
    {
      pending_t *p;
      pool_foreach (p, w->requests)
	if (changed & (1 << p->resolver))
	  {
	    p->address.as_u32 = 0;
	    if (p->slot != READY_SLOT)
	      {
		unlink_waiter (w, p);
		link_waiter (w, p, READY_SLOT);
	      }
	  }
      if (w->ready)
	vlib_node_set_interrupt_pending (vlib_get_main_by_index (w - workers),
					 mihomo_fakeip_sched_node.index);
    }
}

/* Splice two lists without touching payloads. The first packet takes
   the normal rule DPO, later packets use its pinned outbound directly. */
static inline void
append_packets (worker_t *w, u16 *tail, u16 last)
{
  if (*tail)
    {
      u16 first = w->datagrams[*tail - 1].next;
      w->datagrams[*tail - 1].next = w->datagrams[last - 1].next;
      w->datagrams[last - 1].next = first;
    }
  *tail = last;
}

static inline u32
pop_packet (worker_t *w, u16 *tail)
{
  datagram_t *last = w->datagrams + *tail - 1;
  datagram_t *first = w->datagrams + last->next - 1;
  u32 buffer = first->buffer;
  if (first == last)
    *tail = 0;
  else
    last->next = first->next;
  pool_put (w->datagrams, first);
  return buffer;
}

static inline void
discard_packets (worker_t *w, mihomo_fakeip_binding_t *binding)
{
  while (binding->udp_tail)
    vlib_buffer_free_one (vlib_get_main (), pop_packet (w, &binding->udp_tail));
}

void
mihomo_fakeip_cleanup (u32 index, clib_thread_index_t owner)
{
  mihomo_fakeip_binding_t *binding = &mihomo_flow (index)->fakeip;
  ASSERT (binding->handle);
  __atomic_store_n (&binding->published, 0, __ATOMIC_RELEASE);
  if (binding->pending)
    {
      worker_t *worker = &workers[owner];
      pending_t *p = pool_elt_at_index (worker->requests, binding->pending - 1);
      unlink_waiter (worker, p);
      if (p->buffer != ~0)
	vlib_buffer_free_one (vlib_get_main (), p->buffer);
      pool_put (worker->requests, p);
      binding->pending = 0;
    }
  discard_packets (&workers[owner], binding);
  mihomo_main.dns->release (binding->handle);
  binding->handle = 0;
  binding->retry = false;
}

/* Build the same normalized IPv4 key as sfdp-lookup-ip4 without modifying
   feature arc metadata on a miss. */
bool
mihomo_fakeip_reverse (vlib_buffer_t *b, u32 context)
{
  if (!workers || !workers[0].requests)
    return false;
  ip4_header_t *ip = vlib_buffer_get_current (b);
  udp_header_t *ports = ip4_next_header (ip);
  sfdp_session_ip4_key_t key = {
    .context_id = context,
    .ip4_key = {
      .proto = ip->protocol,
      .ip_addr_lo = ip->src_address.as_u32,
      .ip_addr_hi = ip->dst_address.as_u32,
      .port_lo = ports->src_port,
      .port_hi = ports->dst_port,
    },
  };
  u32 dir = sfdp_renormalise_ip4_key (&key, 0);
  clib_bihash_kv_24_8_t kv;
  clib_memcpy_fast (kv.key, &key, sizeof (key));
  if (clib_bihash_search_inline_24_8 (&sfdp_main.table4, &kv) ||
      sfdp_packet_dir_from_lookup (kv.value) == dir)
    return false;
  mihomo_fakeip_binding_t *binding =
    &mihomo_flow (sfdp_session_index_from_lookup (kv.value))->fakeip;
  return __atomic_load_n (&binding->published, __ATOMIC_ACQUIRE) ==
	 1u + sfdp_session_version_from_lookup (kv.value);
}

static bool
add_return_key (sfdp_session_t *session, u32 index, mihomo_fakeip_binding_t *binding)
{
  sfdp_session_ip46_key_t key = { .key4 = session->keys[SFDP_SESSION_KEY_PRIMARY].key4 };
  sfdp_ip4_key_t *ip = &key.key4.ip4_key;
  u32 dir = session->pseudo_dir[SFDP_SESSION_KEY_PRIMARY];
  if (dir)
    ip->ip_addr_lo = binding->real.as_u32;
  else
    ip->ip_addr_hi = binding->real.as_u32;
  if (ip->ip_addr_lo == ip->ip_addr_hi)
    return false;
  dir = sfdp_renormalise_ip4_key (&key.key4, dir);
  binding->original_port = dir ? ip->port_hi : ip->port_lo;
  u16 port = binding->original_port;
  for (u32 attempt = 0; attempt < 32; attempt++)
    {
      u64 hash;
      if (!sfdp_session_try_add_secondary_key (&sfdp_main, session->owning_thread_index,
					       (index << 1) | dir, &key, IP46_TYPE_IP4, &hash))
	{
	  binding->translated_port = port;
	  __atomic_store_n (&binding->published, 1u + session->session_version, __ATOMIC_RELEASE);
	  return true;
	}
      port = clib_host_to_net_u16 (49152 + ((index + attempt) & 16383));
      if (dir)
	ip->port_hi = port;
      else
	ip->port_lo = port;
    }
  return false;
}

static bool
bind_outbound (u32 index, index_t outbound, ip4_address_t real)
{
  if (outbound == INDEX_INVALID)
    return false;

  sfdp_session_t *session = sfdp_session_at_index (index);
  mihomo_fakeip_binding_t *binding = &mihomo_flow (index)->fakeip;
  binding->real = real;
  switch (mihomo_outbound_get (outbound)->action)
    {
    case MIHOMO_ACTION_DIRECT:
      if (!real.as_u32 || !add_return_key (session, index, binding))
	return false;
      break;
    case MIHOMO_ACTION_SESSION:
      /* Recheck after DNS: the selected group member may have changed. */
      if (session->proto == IP_PROTOCOL_UDP &&
	  (!real.as_u32 ||
	   !mihomo_session_mapped_udp (mihomo_outbound_get (outbound)->dpo.dpoi_index)))
	return false;
      break;
    case MIHOMO_ACTION_REJECT:
      break;
    default:
      return false;
    }
  mihomo_flow (index)->binding.outbound = outbound;
  vlib_increment_simple_counter (&mihomo_main.flow_refs, session->owning_thread_index, outbound, 1);
  return true;
}

static void
translate (ip4_header_t *ip, mihomo_fakeip_binding_t *binding, bool reverse)
{
  udp_header_t *ports = ip4_next_header (ip);
  u32 old_addr = reverse ? binding->real.as_u32 : binding->fake.as_u32;
  u32 new_addr = reverse ? binding->fake.as_u32 : binding->real.as_u32;
  u16 old_port = reverse ? binding->translated_port : binding->original_port;
  u16 new_port = reverse ? binding->original_port : binding->translated_port;
  ip_csum_t sum = ip_csum_update (ip->checksum, old_addr, new_addr, ip4_header_t, dst_address);
  ip->checksum = ip_csum_fold (sum);
  bool udp = ip->protocol == IP_PROTOCOL_UDP;
  tcp_header_t *tcp = (void *) ports;
  if (!udp || ports->checksum)
    {
      sum = udp ? ports->checksum : tcp->checksum;
      sum = ip_csum_update (sum, old_addr, new_addr, ip4_header_t, dst_address);
      sum = ip_csum_update (sum, old_port, new_port, udp_header_t, src_port);
      u16 checksum = ip_csum_fold (sum);
      if (udp)
	ports->checksum = checksum ? checksum : 0xffff;
      else
	tcp->checksum = checksum;
    }
  if (reverse)
    {
      ip->src_address.as_u32 = new_addr;
      ports->dst_port = new_port;
    }
  else
    {
      ip->dst_address.as_u32 = new_addr;
      ports->src_port = new_port;
    }
}

static u16
forward (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b, u32 index)
{
  mihomo_fakeip_binding_t *binding = &mihomo_flow (index)->fakeip;
  ip4_header_t *ip = vlib_buffer_get_current (b);
  bool reverse = b->flow_id & 1;
  index_t outbound = mihomo_flow (index)->binding.outbound;
  if (mihomo_flow (index)->binding.sniff_slot)
    return !reverse && ip->dst_address.as_u32 == binding->fake.as_u32 ?
	     mihomo_forward_outbound (vm, node, b, index, outbound) :
	     MIHOMO_NEXT_DROP;
  if (outbound == INDEX_INVALID || (reverse ? ip->src_address.as_u32 != binding->real.as_u32 :
					      ip->dst_address.as_u32 != binding->fake.as_u32))
    return MIHOMO_NEXT_DROP;
  mihomo_outbound_t *ob = mihomo_outbound_get (outbound);
  if (ob->action == MIHOMO_ACTION_DIRECT)
    translate (ip, binding, reverse);
  else if (reverse)
    return MIHOMO_NEXT_DROP;
  return mihomo_forward_outbound (vm, node, b, index, outbound);
}

#define NSTAGES 3
static_always_inline void
stage0 (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b)
{
  vlib_prefetch_buffer_header (b, STORE);
}

static_always_inline void
stage1 (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b)
{
  vlib_prefetch_buffer_data (b, LOAD);
  clib_prefetch_load (&mihomo_flow (sfdp_session_from_flow_index (b->flow_id))->fakeip);
}

/* Only the owner finishing an unsuccessful first lookup may arm a retry.
   Duplicate packets during batching, DNS or DPO resume must not do so.
   Keep the original lease pinned until SFDP deletes this session. */
static_always_inline u16
lookup_result (u32 index, u16 next)
{
  if (PREDICT_FALSE (next == MIHOMO_NEXT_DROP))
    {
      mihomo_fakeip_binding_t *binding = &mihomo_flow (index)->fakeip;
      mihomo_flow_binding_t *flow = &mihomo_flow (index)->binding;
      if (binding->udp_tail)
	discard_packets (&workers[vlib_get_thread_index ()], binding);
      if (binding->handle && !binding->pending && !binding->published && !flow->sniff_slot &&
	  flow->outbound == INDEX_INVALID)
	binding->retry = true;
    }
  return next;
}

static_always_inline u16
last_stage (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b)
{
  u32 index = sfdp_session_from_flow_index (b->flow_id);
  index_t outbound = mihomo_buffer (b)->outbound_index;
  ip4_address_t real = mihomo_flow (index)->fakeip.real;
  if (bind_outbound (index, outbound, real))
    {
      mihomo_fakeip_binding_t *binding = &mihomo_flow (index)->fakeip;
      if (binding->udp_tail)
	{
	  worker_t *w = &workers[vm->thread_index];
	  /* Only packet streams replay a pending burst. DIRECT keeps its
	     existing single-packet retry and return-key semantics. */
	  if (mihomo_outbound_get (outbound)->action == MIHOMO_ACTION_SESSION)
	    {
	      append_packets (w, &w->dispatch, binding->udp_tail);
	      binding->udp_tail = 0;
	    }
	  else
	    discard_packets (w, binding);
	}
      return forward (vm, node, b, index);
    }
  return lookup_result (index, MIHOMO_NEXT_DROP);
}

#include <vnet/pipeline.h>

VLIB_NODE_FN (mihomo_fakeip_resume_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  uword n = dispatch_pipeline (vm, node, frame);
  worker_t *w = &workers[vm->thread_index];
  if (w->dispatch)
    {
      /* Enqueue behind the primary frame, including when it was full. */
      u32 buffers[VLIB_FRAME_SIZE];
      u16 nexts[VLIB_FRAME_SIZE];
      u32 count = 0;
      while (w->dispatch)
	{
	  buffers[count] = pop_packet (w, &w->dispatch);
	  vlib_buffer_t *b = vlib_get_buffer (vm, buffers[count]);
	  nexts[count++] = forward (vm, node, b, sfdp_session_from_flow_index (b->flow_id));
	}
      vlib_buffer_enqueue_to_next (vm, node, buffers, nexts, count);
    }
  return n;
}

VLIB_REGISTER_NODE (mihomo_fakeip_resume_node) = {
  .name = "mihomo-fakeip-resume",
  .sibling_of = "mihomo-group-ip4",
  .format_trace = format_mihomo_trace,
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
};

static_always_inline u16
resume_rule (vlib_buffer_t *b, u32 index, index_t rule, ip4_address_t real)
{
  if (rule == INDEX_INVALID)
    return MIHOMO_NEXT_DROP;
  ASSERT (!(rule & MIHOMO_RULE_RESUME));
  mihomo_flow (index)->fakeip.real = real;
  mihomo_buffer (b)->outbound_index =
    mihomo_rule_pick (rule, mihomo_flow (index)->fakeip.fake, true);
  vnet_buffer (b)->ip.adj_index[VLIB_TX] = rule | MIHOMO_RULE_RESUME;
  return MIHOMO_NEXT_RULE;
}

static_always_inline u16
finish_lookup (vlib_buffer_t *b, u32 index, domain_policy_t *policy, u32 rank, ip4_address_t real)
{
  mihomo_fakeip_binding_t *binding = &mihomo_flow (index)->fakeip;
  if (real.as_u32 && mihomo_fakeip_conflict (binding->fib, real, 32))
    return MIHOMO_NEXT_DROP;
  index_t rule;
  if (policy)
    {
      if (real.as_u32 && policy->first_ip < rank)
	{
	  u32 ip = domain_ip_rank (policy, real, true);
	  rank = clib_min (rank, ip);
	}
      rule = domain_rule (policy, rank);
    }
  else
    {
      if (!real.as_u32)
	return MIHOMO_NEXT_DROP;
      u32 lb = ip4_fib_forwarding_lookup (binding->fib, &real);
      const dpo_id_t *dpo = load_balance_get_bucket (lb, 0);
      if (dpo->dpoi_type != mihomo_main.rule_type)
	return MIHOMO_NEXT_DROP;
      rule = dpo->dpoi_index;
    }
  return resume_rule (b, index, rule, real);
}

static bool
queue_resolution (vlib_main_t *vm, u32 index, mihomo_fakeip_binding_t *binding, u32 rank,
		  u8 resolver_id, mihomo_dns_result_t *result, u32 slot, u32 buffer, u64 matches)
{
  worker_t *worker = &workers[vm->thread_index];
  if (pool_elts (worker->requests) >= VLIB_FRAME_SIZE)
    return false;
  pending_t *p;
  pool_get (worker->requests, p);
  binding->pending = 1 + (p - worker->requests);
  /* Round up after truncating the clock, retaining the resolver's 1 ms
     grace. Its 60 s maximum interval is well inside a signed half-range. */
  p->deadline_ms = (u32) ((u64) (vlib_time_now (vm) * 1000) + result->remaining_ms + 2);
  p->session = index;
  sfdp_session_t *session = sfdp_session_at_index (index);
  p->session_id = session->session_id;
  p->tenant = session->tenant_idx;
  p->buffer = buffer;
  p->resolver = resolver_id;
  p->rank = rank;
  worker->nested_matches[p - worker->requests] = matches;
  p->cancelled = false;
  link_waiter (worker, p, slot);
  return true;
}

static int
finish_sniff (u32 index, domain_policy_t *policy, u32 rank, ip4_address_t real, bool mapped)
{
  if (real.as_u32 && mihomo_fakeip_conflict (policy->fib, real, 32))
    return -1;
  if (!policy->ends && real.as_u32 && (!mapped || policy->first_ip < rank))
    {
      u32 ip = domain_ip_rank (policy, real, mapped);
      rank = clib_min (rank, ip);
    }
  index_t rule = domain_rule (policy, rank);
  if (rule == INDEX_INVALID)
    return -1;
  index_t selected =
    mihomo_rule_pick (rule, mapped ? mihomo_flow (index)->fakeip.fake : real, true);
  mihomo_outbound_t *ob = mihomo_outbound_get (selected);
  if (ob->action == MIHOMO_ACTION_REJECT || (ob->action == MIHOMO_ACTION_DIRECT && !real.as_u32))
    return -1;
  mihomo_flow (index)->binding.outbound = selected;
  vlib_increment_simple_counter (&mihomo_main.flow_refs, vlib_get_thread_index (), selected, 1);
  return ob->action == MIHOMO_ACTION_DIRECT ? 0 : (int) ob->dpo.dpoi_index;
}

/* A sniffed name decides the rule independently of override-destination.
   An accepted TCP client needs a Session connect even for DIRECT. */
__clib_export int
mihomo_sniff_decide (u32 index, const char *host, const char *destination, ip4_address_t *dst)
{
  sfdp_session_t *session = sfdp_session_at_index (index);
  u32 table = session->keys[SFDP_SESSION_KEY_PRIMARY].key4.context_id;
  domain_policy_t *policy = domain_policy_get (fib_table_find (FIB_PROTOCOL_IP4, table));
  if (!policy || mihomo_session (session)->generation != mihomo_generation (session->tenant_idx) ||
      !mihomo_flow (index)->binding.sniff_slot ||
      mihomo_flow (index)->binding.sniff_slot == INDEX_INVALID ||
      session->owning_thread_index != vlib_get_thread_index () ||
      mihomo_flow (index)->binding.outbound != INDEX_INVALID)
    return -1;
  mihomo_sniff_unlink (index, session->owning_thread_index);
  bool mapped = mihomo_fakeip_bound (index);
  const char *name = host && host[0] ? host : destination;
  u32 best = domain_lookup (policy, name);
  u64 matches = domain_nested_matches (policy, name);
  u32 rank =
    policy->ends ? domain_evaluate (policy, index, best, matches, *dst, mapped, !mapped) : best;
  index_t rule = domain_rule (policy, rank);
  if (rank != ~0 && rule == INDEX_INVALID)
    return -1;
  if (!mapped)
    return finish_sniff (index, policy, rank, *dst, false);
  mihomo_fakeip_binding_t *binding = &mihomo_flow (index)->fakeip;
  if (!destination || !mihomo_fakeip_enabled (policy->fib))
    return -1;
  dst->as_u32 = 0;
  if (rank == ~0 || policy->first_ip < rank ||
      mihomo_outbound_get (mihomo_rule_pick (rule, binding->fake, false))->action ==
	MIHOMO_ACTION_DIRECT)
    {
      vlib_main_t *vm = vlib_get_main ();
      mihomo_dns_result_t result = { 0 };
      u32 slot;
      if (!mihomo_main.dns->resolve_slot (vm, binding->resolver_id, destination, &result, &slot))
	{
	  if (result.state == MIHOMO_DNS_STATE_PENDING)
	    return queue_resolution (vm, index, binding, best, binding->resolver_id, &result, slot,
				     ~0, matches) ?
		     -2 :
		     -1;
	  if (result.state == MIHOMO_DNS_STATE_READY)
	    *dst = result.address;
	}
    }
  if (rank == ~0 && policy->ends)
    rank = domain_evaluate (policy, index, best, matches, *dst, true, true);
  return finish_sniff (index, policy, rank, *dst, true);
}

static_always_inline u16
resolve_mapping (vlib_main_t *vm, vlib_buffer_t *b, u32 index, mihomo_fakeip_result_t *mapping,
		 domain_policy_t *policy, u32 rank)
{
  mihomo_fakeip_binding_t *binding = &mihomo_flow (index)->fakeip;
  u64 matches = 0;
  u32 decision = rank;
  if (policy)
    {
      if (policy->ends)
	{
	  matches = domain_nested_matches (policy, mapping->name);
	  decision =
	    domain_evaluate (policy, index, rank, matches, (ip4_address_t){ 0 }, true, false);
	}
      if (decision != ~0)
	{
	  index_t rule = domain_rule (policy, decision);
	  if (rule == INDEX_INVALID)
	    return MIHOMO_NEXT_DROP;
	  if (decision < policy->first_ip)
	    {
	      index_t selected = mihomo_rule_pick (rule, binding->fake, false);
	      if (selected == INDEX_INVALID)
		return MIHOMO_NEXT_DROP;
	      mihomo_outbound_t *ob = mihomo_outbound_get (selected);
	      /* Reject immediately. TCP can send the original name, but
		 a packet stream needs a real address after rule selection. */
	      if (ob->action == MIHOMO_ACTION_REJECT ||
		  (ob->action == MIHOMO_ACTION_SESSION &&
		   sfdp_session_at_index (index)->proto == IP_PROTOCOL_TCP))
		return resume_rule (b, index, rule, (ip4_address_t){ 0 });
	      if (ob->action == MIHOMO_ACTION_SESSION &&
		  !mihomo_session_mapped_udp (ob->dpo.dpoi_index))
		return MIHOMO_NEXT_DROP;
	    }
	}
    }
  mihomo_dns_result_t result = { 0 };
  u32 slot;
  int rv = mihomo_main.dns->resolve_slot (vm, mapping->resolver_id, mapping->name, &result, &slot);
  if (rv || result.state != MIHOMO_DNS_STATE_PENDING)
    {
      ip4_address_t real =
	!rv && result.state == MIHOMO_DNS_STATE_READY ? result.address : (ip4_address_t){ 0 };
      /* Only a reached resolving predicate suspended the first evaluation. */
      if (decision == ~0 && policy && policy->ends)
	decision = domain_evaluate (policy, index, rank, matches, real, true, true);
      return finish_lookup (b, index, policy, decision, real);
    }

  return queue_resolution (vm, index, binding, rank, mapping->resolver_id, &result, slot,
			   vlib_get_buffer_index (vm, b), matches) ?
	   MIHOMO_HELD :
	   MIHOMO_NEXT_DROP;
}

u16
mihomo_fakeip_output (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b,
		      sfdp_session_t *session, u32 index, mihomo_fakeip_batch_t *batch, u16 pos)
{
  if (!workers || !workers[0].requests)
    return MIHOMO_NEXT_DROP;
  u32 table = session->keys[SFDP_SESSION_KEY_PRIMARY].key4.context_id;
  mihomo_fakeip_binding_t *binding = &mihomo_flow (index)->fakeip;
  u32 fib = mihomo_buffer (b)->fib_index;
  if (!mihomo_fakeip_enabled (fib) || (binding->handle && binding->fib != fib) ||
      mihomo_main.config_by_fib[fib].context_id != table ||
      mihomo_main.config_by_fib[fib].mode != MIHOMO_STATEFUL)
    return MIHOMO_NEXT_DROP;
  if (binding->handle && !binding->retry)
    {
      if (session->proto != IP_PROTOCOL_UDP ||
	  mihomo_flow (index)->binding.outbound != INDEX_INVALID)
	return forward (vm, node, b, index);
      worker_t *w = &workers[vm->thread_index];
      if ((b->flow_id & 1) || pool_elts (w->datagrams) == VLIB_FRAME_SIZE)
	return MIHOMO_NEXT_DROP;
      datagram_t *d;
      pool_get (w->datagrams, d);
      d->buffer = vlib_get_buffer_index (vm, b);
      d->next = 1 + (d - w->datagrams);
      append_packets (w, &binding->udp_tail, d->next);
      return MIHOMO_HELD;
    }

  ip4_header_t *ip = vlib_buffer_get_current (b);
  mihomo_fakeip_result_t *mapping = batch->mappings + batch->count;
  if ((b->flow_id & 1) || mihomo_flow (index)->binding.outbound != INDEX_INVALID ||
      !mihomo_fakeip_conflict (fib, ip->dst_address, 32) || !mihomo_main.dns)
    return MIHOMO_NEXT_DROP;
  if (binding->handle)
    {
      if (ip->dst_address.as_u32 != binding->fake.as_u32 ||
	  mihomo_main.dns->held_name (binding->handle, mapping->name))
	return MIHOMO_NEXT_DROP;
      mapping->resolver_id = binding->resolver_id;
      binding->retry = false;
    }
  else
    {
      if (mihomo_main.dns->hold (mihomo_fakeip_routes[fib].mapping_index, ip->dst_address, mapping))
	return MIHOMO_NEXT_DROP;
      binding->real.as_u32 = 0;
      binding->pending = 0;
      binding->retry = false;
      binding->udp_tail = 0;
      binding->handle = mapping->handle;
      binding->fib = fib;
      binding->fake = ip->dst_address;
      binding->resolver_id = mapping->resolver_id;
    }
  domain_policy_t *policy = domain_policy_get (fib);
  if (policy)
    {
      if (mihomo_should_sniff (policy, index, ip, mapping->name))
	{
	  mihomo_sniff_wait (index, fib);
	  return forward (vm, node, b, index);
	}
      u32 slot = batch->count++;
      batch->positions[slot] = pos;
      batch->queries[slot] = domain_query (policy, mapping->name);
      u32 key = binding->handle & (ARRAY_LEN (batch->ranks) - 1);
      mihomo_fakeip_rank_t *cached = batch->ranks + key;
      if ((batch->valid & (1u << key)) && cached->handle == binding->handle && cached->fib == fib)
	{
	  batch->queries[slot].name = 0;
	  batch->queries[slot].best = cached->rank;
	}
      else
	batch->needs_lookup = true;
      return MIHOMO_BATCHED;
    }
  return lookup_result (index, resolve_mapping (vm, b, index, mapping, 0, ~0));
}

bool
mihomo_fakeip_flush (vlib_main_t *vm, vlib_node_runtime_t *node, mihomo_fakeip_batch_t *batch,
		     vlib_buffer_t **buffers, u16 *nexts)
{
  bool held = false;
  if (batch->needs_lookup)
    domain_fib_lookup_batch (batch->queries, batch->count);
  for (u32 i = 0; i < batch->count; i++)
    {
      u16 pos = batch->positions[i];
      vlib_buffer_t *b = buffers[pos];
      u32 index = sfdp_session_from_flow_index (b->flow_id);
      mihomo_fakeip_binding_t *binding = &mihomo_flow (index)->fakeip;
      domain_policy_t *policy = domain_policy_get (binding->fib);
      /* Keep the first handle to avoid evictions on alternating aliases. */
      u32 key = binding->handle & (ARRAY_LEN (batch->ranks) - 1);
      if (!(batch->valid & (1u << key)))
	{
	  mihomo_fakeip_rank_t *cached = batch->ranks + key;
	  cached->handle = binding->handle;
	  cached->fib = binding->fib;
	  cached->rank = batch->queries[i].best;
	  batch->valid |= 1u << key;
	}
      u16 next =
	resolve_mapping (vm, b, index, batch->mappings + i, policy, batch->queries[i].best);
      nexts[pos] = lookup_result (index, next);
      held |= nexts[pos] == MIHOMO_HELD;
      if (nexts[pos] == MIHOMO_NEXT_DROP)
	b->error = node->errors[0];
    }
  batch->count = 0;
  batch->needs_lookup = false;
  return held;
}

VLIB_NODE_FN (mihomo_fakeip_sched_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  /* The resolver signals this owner on completion, timeout or flush. */
  if (!workers)
    return 0;
  worker_t *worker = &workers[vm->thread_index];
  u32 buffers[VLIB_FRAME_SIZE];
  u16 nexts[VLIB_FRAME_SIZE];
  u32 count = 0;
  u32 now_ms = (u32) (u64) (vlib_time_now (vm) * 1000);
  while (worker->ready)
    {
      pending_t *p = pool_elt_at_index (worker->requests, worker->ready - 1);
      unlink_waiter (worker, p);
      /* Deletion normally unlinks the waiter before SFDP recycles its
	 index. Validate both links before consuming a completion. */
      u32 index = p->session;
      sfdp_session_t *session = sfdp_session_at_index_no_check (index);
      if (session->session_id != p->session_id || session->tenant_idx != p->tenant ||
	  session->owning_thread_index != vm->thread_index ||
	  mihomo_flow (index)->fakeip.pending != 1 + (p - worker->requests))
	{
	  if (p->buffer != ~0)
	    vlib_buffer_free_one (vm, p->buffer);
	  pool_put (worker->requests, p);
	  continue;
	}
      mihomo_fakeip_binding_t *binding = &mihomo_flow (index)->fakeip;
      u32 fib = binding->fib;
      binding->pending = 0;
      if (mihomo_flow (index)->generation != mihomo_generation (p->tenant))
	p->cancelled = true;
      domain_policy_t *policy = domain_policy_get (fib);
      u32 rank = p->rank;
      ip4_address_t real = (i32) (p->deadline_ms - now_ms) > 0 ? p->address : (ip4_address_t){ 0 };
      if (!p->cancelled && policy && policy->ends)
	rank = domain_evaluate (policy, index, rank, worker->nested_matches[p - worker->requests],
				real, true, true);
      if (p->buffer == ~0)
	{
	  int result = -1;
	  if (policy && !p->cancelled && mihomo_fakeip_enabled (fib))
	    result = finish_sniff (index, policy, rank, real, true);
	  pool_put (worker->requests, p);
	  mihomo_session_decided (index, result, real);
	  continue;
	}
      vlib_buffer_t *b = vlib_get_buffer (vm, p->buffer);
      buffers[count] = p->buffer;
      nexts[count] = MIHOMO_NEXT_DROP;
      if (mihomo_fakeip_enabled (fib) && mihomo_buffer (b)->fib_index == fib &&
	  mihomo_main.config_by_fib[fib].mode == MIHOMO_STATEFUL && !p->cancelled)
	{
	  nexts[count] = finish_lookup (b, index, policy, rank, real);
	}
      if (lookup_result (index, nexts[count]) == MIHOMO_NEXT_DROP)
	b->error = node->errors[0];
      count++;
      pool_put (worker->requests, p);
    }
  if (count)
    vlib_buffer_enqueue_to_next (vm, node, buffers, nexts, count);
  return count;
}

static char *errors[] = { "Fake-IP resolution or outbound selection failed" };

VLIB_REGISTER_NODE (mihomo_fakeip_sched_node) = {
  .name = "mihomo-fakeip-sched",
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
  .sibling_of = "mihomo-group-ip4",
  .format_trace = format_mihomo_trace,
  .vector_size = sizeof (u32),
  .n_errors = ARRAY_LEN (errors),
  .error_strings = errors,
};
