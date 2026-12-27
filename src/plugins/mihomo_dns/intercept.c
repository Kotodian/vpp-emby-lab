/* SPDX-License-Identifier: Apache-2.0 */
#include <mihomo_dns/resolver.h>
#include <mihomo_dns/fakeip/fakeip.h>
#include <dns/dns_packet.h>
#include <vnet/udp/udp_packet.h>

static u32 queue_index = ~0;
static vlib_node_registration_t query_node, reply_node;

#define increment(field)                                                                           \
  vlib_increment_simple_counter (&mihomo_dns_main.counters.field, vm->thread_index, 0, 1)

/* Only the first packet thread accesses waiter lists outside a barrier.
   Links are one-based indices. Each resolver slot owns a list until its
   terminal attempt, then SCHED sends a bounded frame per dispatch. */
typedef struct
{
  u32 bi, ttl;
  ip4_address_t address;
  u16 next;
  u8 resolver_id, rcode;
} waiter_t;
STATIC_ASSERT_SIZEOF (waiter_t, 16);
STATIC_ASSERT_OFFSET_OF (waiter_t, next, 12);

static waiter_t *waiters;
static u16 heads[DNS_MAX_CAPACITY], ready;
#define MAX_WAITERS 1024

static void
finish_list (u32 slot, ip4_address_t address, u32 ttl, u8 rcode)
{
  u16 link = heads[slot];
  if (!link)
    return;
  heads[slot] = 0;
  while (link)
    {
      waiter_t *w = pool_elt_at_index (waiters, link - 1);
      u16 next = w->next;
      w->address = address;
      w->ttl = ttl;
      w->rcode = rcode;
      w->next = ready;
      ready = link;
      link = next;
    }
  vlib_node_set_interrupt_pending (vlib_get_main_by_index (dns_owner_thread (0)), reply_node.index);
}

void
dns_intercept_finish (dns_worker_t *worker, dns_entry_t *entry, ip4_address_t address, u32 ttl,
		      u8 rcode)
{
  if (mihomo_dns_main.slot_done)
    mihomo_dns_main.slot_done (worker - mihomo_dns_main.workers, entry - worker->entries,
			       ttl && ttl <= 0x7fffffff && !rcode ? address : (ip4_address_t){});
  if (worker == &mihomo_dns_main.workers[dns_owner_thread (0)])
    finish_list (entry - worker->entries, address, ttl, rcode);
}

void
dns_intercept_flush (u8 changed)
{
  if (mihomo_dns_main.slots_flush)
    mihomo_dns_main.slots_flush (changed);
  if (!pool_elts (waiters))
    return;
  for (u32 i = 0; i < ARRAY_LEN (heads); i++)
    if (heads[i] && (changed & (1 << waiters[heads[i] - 1].resolver_id)))
      finish_list (i, (ip4_address_t){}, 0, DNS_RCODE_SERVER_FAILURE);
  for (u16 link = ready; link; link = waiters[link - 1].next)
    if (changed & (1 << waiters[link - 1].resolver_id))
      waiters[link - 1].rcode = DNS_RCODE_SERVER_FAILURE;
}

STATIC_ASSERT (sizeof (dns_intercept_t) <= VNET_BUFFER_OPAQUE_SIZE, "DNS handoff metadata");

static_always_inline dns_intercept_t *
binding (vlib_buffer_t *b)
{
  u32 rx = vnet_buffer (b)->sw_if_index[VLIB_RX];
  if (rx >= vec_len (mihomo_dns_main.interfaces))
    return 0;
  dns_intercept_t *cfg = &mihomo_dns_main.interfaces[rx];
  const dns_intercept_t *saved = vnet_buffer_get_opaque (b);
  if (!cfg->enabled || cfg->table_id != saved->table_id || cfg->resolver_id != saved->resolver_id ||
      cfg->fakeip != saved->fakeip)
    return 0;
  return cfg;
}

/* The API barrier protects the owner lists. Unlink canceled buffers before
   the interface index can be reused and let the owner free them in SCHED. */
static void
cancel_interface (u32 sw_if_index)
{
  if (!pool_elts (waiters))
    return;
  vlib_main_t *vm = vlib_get_main ();
  for (u32 i = 0; i < ARRAY_LEN (heads); i++)
    {
      u16 *link = &heads[i];
      while (*link)
	{
	  waiter_t *w = &waiters[*link - 1];
	  vlib_buffer_t *b = vlib_get_buffer (vm, w->bi);
	  if (vnet_buffer (b)->sw_if_index[VLIB_RX] != sw_if_index)
	    {
	      link = &w->next;
	      continue;
	    }
	  u16 canceled = *link;
	  *link = w->next;
	  w->next = ready;
	  ready = canceled;
	}
    }
  /* Invalidate already completed replies too, before reusing sw_if_index. */
  for (u16 link = ready; link; link = waiters[link - 1].next)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, waiters[link - 1].bi);
      if (vnet_buffer (b)->sw_if_index[VLIB_RX] == sw_if_index)
	vnet_buffer (b)->sw_if_index[VLIB_RX] = ~0;
    }
  if (ready)
    vlib_node_set_interrupt_pending (vlib_get_main_by_index (dns_owner_thread (0)),
				     reply_node.index);
}

static bool
parse (vlib_main_t *vm, vlib_buffer_t *b, char *name, u16 *type)
{
  ip4_header_t *ip = vlib_buffer_get_current (b);
  udp_header_t *udp = (void *) (ip + 1);
  dns_header_t *dns = (void *) (udp + 1);
  u32 len = clib_net_to_host_u16 (ip->length);
  if (ip->ip_version_and_header_length != 0x45 || (b->flags & VLIB_BUFFER_NEXT_PRESENT) ||
      len > b->current_length || len < sizeof (*ip) + sizeof (*udp) + sizeof (*dns) ||
      clib_net_to_host_u16 (udp->length) != len - sizeof (*ip) || !udp->src_port ||
      (udp->checksum && ip4_tcp_udp_compute_checksum (vm, b, ip)) ||
      (dns->flags & clib_host_to_net_u16 (DNS_QR | DNS_OPCODE_MASK | DNS_TC)) ||
      dns->qdcount != clib_host_to_net_u16 (1) || dns->anscount || dns->nscount)
    return false;
  u8 *end = (u8 *) ip + len, *p = (u8 *) (dns + 1);
  u32 n = 0;
  while (p < end && *p)
    {
      u8 size = *p++;
      if (size > 63 || end - p < size || n + !!n + size > 253)
	return false;
      if (n)
	name[n++] = '.';
      for (u32 i = 0; i < size; i++)
	{
	  u8 c = *p++;
	  if (!c || c == '.')
	    return false;
	  name[n++] = c >= 'A' && c <= 'Z' ? c + 32 : c;
	}
    }
  if (!n || end - p < 1 + sizeof (dns_query_t))
    return false;
  name[n] = 0;
  dns_query_t *q = (void *) (p + 1);
  if (q->class != clib_host_to_net_u16 (DNS_CLASS_IN))
    return false;
  *type = clib_net_to_host_u16 (q->type);
  p = (u8 *) (q + 1);
  if (dns->arcount)
    {
      if (dns->arcount != clib_host_to_net_u16 (1) || end - p < 1 + sizeof (dns_rr_t) || *p)
	return false;
      dns_rr_t *opt = (void *) (p + 1);
      if (opt->type != clib_host_to_net_u16 (41) ||
	  end - opt->rdata != clib_net_to_host_u16 (opt->rdlength))
	return false;
    }
  else if (end != p)
    return false;
  if (b->current_length + vlib_buffer_space_left_at_end (vm, b) <
      p - (u8 *) ip + 2 + sizeof (dns_rr_t) + sizeof (ip4_address_t))
    return false;
  b->current_length = p - (u8 *) ip;
  return true;
}

static void
answer (vlib_main_t *vm, vlib_buffer_t *b, ip4_address_t address, u32 ttl, u8 rcode)
{
  ip4_header_t *ip = vlib_buffer_get_current (b);
  udp_header_t *udp = (void *) (ip + 1);
  dns_header_t *dns = (void *) (udp + 1);
  dns->flags =
    (dns->flags & clib_host_to_net_u16 (DNS_RD)) | clib_host_to_net_u16 (DNS_QR | DNS_RA | rcode);
  dns->arcount = 0;
  if (!rcode && (ttl || address.as_u32))
    {
      u8 *p = (u8 *) ip + b->current_length;
      p[0] = 0xc0;
      p[1] = sizeof (*dns);
      dns_rr_t *rr = (void *) (p + 2);
      rr->type = clib_host_to_net_u16 (DNS_TYPE_A);
      rr->class = clib_host_to_net_u16 (DNS_CLASS_IN);
      rr->ttl = clib_host_to_net_u32 (ttl);
      rr->rdlength = clib_host_to_net_u16 (4);
      clib_memcpy (rr->rdata, &address, 4);
      b->current_length += 2 + sizeof (*rr) + 4;
      dns->anscount = clib_host_to_net_u16 (1);
    }
  if (rcode == DNS_RCODE_SERVER_FAILURE)
    increment (servfail);
  increment (replies);
  ip4_address_t src = ip->src_address;
  ip->src_address = ip->dst_address;
  ip->dst_address = src;
  ip->ttl = 64;
  ip->length = clib_host_to_net_u16 (b->current_length);
  ip->checksum = ip4_header_checksum (ip);
  udp->dst_port = udp->src_port;
  udp->src_port = clib_host_to_net_u16 (53);
  udp->length = clib_host_to_net_u16 (b->current_length - sizeof (*ip));
  udp->checksum = 0;
  udp->checksum = ip4_tcp_udp_compute_checksum (vm, b, ip);
  if (!udp->checksum)
    udp->checksum = 0xffff;
  clib_memset (vnet_buffer_get_opaque (b), 0, sizeof (dns_intercept_t));
  b->flow_id = 0;
  vnet_buffer (b)->ip.adj_index[VLIB_TX] = ~0;
  b->flags |= VNET_BUFFER_F_LOCALLY_ORIGINATED;
  vnet_buffer (b)->sw_if_index[VLIB_TX] = ~0;
}

VLIB_NODE_FN (reply_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 buffers[VLIB_FRAME_SIZE], n = 0;
  for (u32 i = 0; ready && i < VLIB_FRAME_SIZE; i++)
    {
      waiter_t *w = pool_elt_at_index (waiters, ready - 1);
      ready = w->next;
      vlib_buffer_t *b = vlib_get_buffer (vm, w->bi);
      if (binding (b))
	{
	  answer (vm, b, w->address, w->ttl, w->rcode);
	  buffers[n++] = w->bi;
	}
      else
	vlib_buffer_free_one (vm, w->bi);
      pool_put (waiters, w);
    }
  if (n)
    vlib_buffer_enqueue_to_single_next (vm, node, buffers, 0, n);
  if (ready)
    vlib_node_set_interrupt_pending (vm, node->node_index);
  vlib_set_simple_counter (&mihomo_dns_main.counters.waiting, vm->thread_index, 0,
			   pool_elts (waiters));
  return n;
}

VLIB_REGISTER_NODE (reply_node, static) = {
  .name = "mihomo-dns-reply",
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
  .n_next_nodes = 1,
  .next_nodes = { "ip4-lookup" },
};

static bool
resolve (vlib_main_t *vm, u32 bi, const dns_key_t *key, ip4_address_t *address, u32 *ttl, int *rv)
{
  mihomo_dns_result_t result;
  u32 slot;
  *rv = dns_lookup (vm, key, false, &result, &slot);
  if (*rv)
    return false;
  if (result.state == MIHOMO_DNS_STATE_READY)
    {
      *address = result.address;
      *ttl = result.remaining_ms / 1000;
      return false;
    }
  if (pool_elts (waiters) == MAX_WAITERS)
    {
      *rv = VNET_API_ERROR_LIMIT_EXCEEDED;
      return false;
    }
  waiter_t *w;
  pool_get_zero (waiters, w);
  w->bi = bi;
  w->resolver_id = key->resolver_id;
  w->next = heads[slot];
  heads[slot] = w - waiters + 1;
  vlib_set_simple_counter (&mihomo_dns_main.counters.waiting, vm->thread_index, 0,
			   pool_elts (waiters));
  return true;
}

VLIB_NODE_FN (query_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 *from = vlib_frame_vector_args (frame), n = 0;
  u16 nexts[VLIB_FRAME_SIZE];
  vlib_buffer_t *buffers[VLIB_FRAME_SIZE + 4];
  vlib_get_buffers (vm, from, buffers, frame->n_vectors);
  vlib_buffers_prefetch_pad (buffers, frame->n_vectors, 4);
  for (u32 i = 0; i < frame->n_vectors; i++)
    {
      vlib_prefetch_buffer_header (buffers[i + 4], STORE);
      vlib_prefetch_buffer_data (buffers[i + 4], LOAD);
      u32 bi = from[i];
      vlib_buffer_t *b = buffers[i];
      dns_intercept_t *cfg = binding (b);
      char name[254];
      dns_key_t key = {};
      u16 type;
      if (!cfg || !parse (vm, b, name, &type) || !dns_encode_name (name, key.name))
	{
	  increment (malformed);
	  nexts[n] = 1;
	}
      else
	{
	  ip4_address_t address = {};
	  u32 ttl = 0;
	  int rv = 0;
	  if (type == DNS_TYPE_A)
	    {
	      rv = cfg->fakeip ? mihomo_fakeip_allocate (cfg->table_id, name, &address, &ttl) : 1;
	      key.resolver_id = cfg->resolver_id;
	      if (rv > 0 && resolve (vm, bi, &key, &address, &ttl, &rv))
		continue;
	    }
	  answer (vm, b, address, ttl, rv ? DNS_RCODE_SERVER_FAILURE : 0);
	  nexts[n] = 0;
	}
      from[n++] = bi;
    }
  if (n)
    vlib_buffer_enqueue_to_next (vm, node, from, nexts, n);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (query_node, static) = {
  .name = "mihomo-dns-query",
  .vector_size = sizeof (u32),
  .n_next_nodes = 2,
  .next_nodes = { "ip4-lookup", "error-drop" },
};

VLIB_NODE_FN (mihomo_dns_input_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 *from = vlib_frame_vector_args (frame), handoff[VLIB_FRAME_SIZE], n = 0, remote = 0;
  u16 nexts[VLIB_FRAME_SIZE];
  u32 owner = dns_owner_thread (0);
  vlib_buffer_t *buffers[VLIB_FRAME_SIZE + 4];
  vlib_get_buffers (vm, from, buffers, frame->n_vectors);
  vlib_buffers_prefetch_pad (buffers, frame->n_vectors, 4);
  for (u32 i = 0; i < frame->n_vectors; i++)
    {
      vlib_prefetch_buffer_header (buffers[i + 4], STORE);
      vlib_prefetch_buffer_data (buffers[i + 4], LOAD);
      vlib_buffer_t *b = buffers[i];
      ip4_header_t *ip = vlib_buffer_get_current (b);
      u32 next;
      vnet_feature_next (&next, b);
      if (ip->protocol == IP_PROTOCOL_UDP)
	{
	  udp_header_t *udp = ip4_next_header (ip);
	  if (ip4_is_fragment (ip) || b->current_length < ip4_header_bytes (ip) + sizeof (*udp))
	    next = 1;
	  else if (udp->dst_port == clib_host_to_net_u16 (53))
	    {
	      increment (intercepted);
	      const dns_intercept_t *cfg =
		&mihomo_dns_main.interfaces[vnet_buffer (b)->sw_if_index[VLIB_RX]];
	      dns_intercept_t *saved = vnet_buffer_get_opaque (b);
	      *saved = *cfg;
	      if (vm->thread_index != owner)
		{
		  handoff[remote++] = from[i];
		  continue;
		}
	      next = 0;
	    }
	}
      nexts[n] = next;
      from[n++] = from[i];
    }
  if (remote)
    {
      u32 sent =
	vlib_buffer_enqueue_to_single_thread (vm, node, queue_index, handoff, owner, remote);
      if (sent < remote)
	vlib_increment_simple_counter (&mihomo_dns_main.counters.handoff_drops, vm->thread_index, 0,
				       remote - sent);
    }
  if (n)
    vlib_buffer_enqueue_to_next (vm, node, from, nexts, n);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (mihomo_dns_input_node) = {
  .name = "mihomo-dns-input",
  .vector_size = sizeof (u32),
  .n_next_nodes = 2,
  .next_nodes = { "mihomo-dns-query", "error-drop" },
};

VNET_FEATURE_INIT (mihomo_dns_input, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "mihomo-dns-input",
  .runs_before = VNET_FEATURES ("ip4-lookup", "hsi4-in"),
};

int
dns_intercept_set (u32 sw_if_index, bool enable, u32 table_id, u8 resolver_id, bool fakeip)
{
  if (!vnet_sw_interface_is_api_valid (vnet_get_main (), sw_if_index))
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;
  if (enable && resolver_id >= DNS_MAX_RESOLVERS)
    return VNET_API_ERROR_INVALID_VALUE;
  if (enable && !waiters)
    {
      _pool_init_fixed ((void **) &waiters, sizeof (*waiters), MAX_WAITERS, CLIB_CACHE_LINE_BYTES);
      if (vlib_num_workers ())
	queue_index = vlib_handoff_alloc_queues (
	  &(vlib_handoff_alloc_queues_args_t){ .node_index = query_node.index, .queue_size = 64 });
    }
  vec_validate (mihomo_dns_main.interfaces, sw_if_index);
  dns_intercept_t *cfg = &mihomo_dns_main.interfaces[sw_if_index];
  if (cfg->enabled != enable)
    {
      int rv =
	vnet_feature_enable_disable ("ip4-unicast", "mihomo-dns-input", sw_if_index, enable, 0, 0);
      if (rv)
	return rv;
    }
  else if (!enable ||
	   (cfg->table_id == table_id && cfg->resolver_id == resolver_id && cfg->fakeip == fakeip))
    return 0;
  if (cfg->enabled)
    cancel_interface (sw_if_index);
  *cfg = (dns_intercept_t){
    .table_id = table_id, .resolver_id = resolver_id, .fakeip = fakeip, .enabled = enable
  };
  return 0;
}

static clib_error_t *
interface_event (vnet_main_t *vnm, u32 index, u32 is_add)
{
  if (!is_add && index < vec_len (mihomo_dns_main.interfaces) &&
      mihomo_dns_main.interfaces[index].enabled)
    dns_intercept_set (index, false, 0, 0, false);
  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (interface_event);
