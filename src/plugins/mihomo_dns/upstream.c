/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_dns/resolver.h>
#include <dns/dns_packet.h>
#include <vnet/ip/ip_sas.h>
#include <vnet/udp/udp_packet.h>
#include <sys/random.h>
#include <vlib/handoff.h>

/* Keep recent IDs out of circulation across slot reuse and reconfiguration. */
static int
new_id (bootstrap_worker_t *worker, u16 *id)
{
  u16 candidate;
  for (int attempt = 0; attempt < 8; attempt++)
    {
      if (getrandom (&candidate, sizeof (candidate), 0) != sizeof (candidate))
	return VNET_API_ERROR_SYSCALL_ERROR_1;
      u32 i;
      for (i = 0; i < ARRAY_LEN (worker->recent); i++)
	if (worker->recent[i] == candidate)
	  break;
      if (i == ARRAY_LEN (worker->recent) && !hash_get (worker->by_id, candidate))
	{
	  worker->recent[worker->cursor++] = candidate;
	  *id = candidate;
	  return 0;
	}
    }
  return VNET_API_ERROR_LIMIT_EXCEEDED;
}

int
bootstrap_send (vlib_main_t *vm, bootstrap_worker_t *worker, bootstrap_entry_t *entry)
{
  u32 bi;
  if (!ip4_sas (0, ~0, &bootstrap.server, &entry->source))
    return VNET_API_ERROR_NO_MATCHING_INTERFACE;
  int rv = new_id (worker, &entry->id);
  if (rv)
    return rv;
  if (vlib_buffer_alloc (vm, &bi, 1) != 1)
    return VNET_API_ERROR_NO_MEMORY;

  vlib_buffer_t *b = vlib_get_buffer (vm, bi);
  ip4_header_t *ip = vlib_buffer_get_current (b);
  udp_header_t *udp = (void *) (ip + 1);
  dns_header_t *dns = (void *) (udp + 1);
  u32 len = strlen ((char *) entry->name) + 1;
  dns_query_t *q = (void *) ((u8 *) (dns + 1) + len);

  b->current_length = sizeof (*ip) + sizeof (*udp) + sizeof (*dns) + len + sizeof (*q);
  b->flags |= VNET_BUFFER_F_LOCALLY_ORIGINATED;
  vnet_buffer (b)->sw_if_index[VLIB_RX] = 0;
  vnet_buffer (b)->sw_if_index[VLIB_TX] = 0; /* Table 0, bypass policy FIBs */
  *ip = (ip4_header_t){
    .ip_version_and_header_length = 0x45,
    .length = clib_host_to_net_u16 (b->current_length),
    .ttl = 64,
    .protocol = IP_PROTOCOL_UDP,
    .src_address = entry->source,
    .dst_address = bootstrap.server,
  };
  ip->checksum = ip4_header_checksum (ip);
  *udp = (udp_header_t){
    .src_port = clib_host_to_net_u16 (worker->port),
    .dst_port = clib_host_to_net_u16 (53),
    .length = clib_host_to_net_u16 (b->current_length - sizeof (*ip)),
  };
  *dns = (dns_header_t){
    .id = entry->id,
    .flags = clib_host_to_net_u16 (DNS_RD),
    .qdcount = clib_host_to_net_u16 (1),
  };
  clib_memcpy (dns + 1, entry->name, len);
  q->type = clib_host_to_net_u16 (DNS_TYPE_A);
  q->class = clib_host_to_net_u16 (DNS_CLASS_IN);
  udp->checksum = ip4_tcp_udp_compute_checksum (vm, b, ip);
  if (!udp->checksum)
    udp->checksum = 0xffff;

  vlib_frame_t *frame = vlib_get_frame_to_node (vm, ip4_lookup_node.index);
  u32 *to = vlib_frame_vector_args (frame);
  to[0] = bi;
  frame->n_vectors = 1;
  vlib_put_frame_to_node (vm, ip4_lookup_node.index, frame);
  return 0;
}

/* Return the offset following the encoded name, even after a pointer.
   Each pointer must refer to an earlier, already encoded suffix. */
static u32
read_name (const u8 *msg, u32 size, u32 pos, u8 *out)
{
  u32 next = 0, used = 0, limit = pos;
  while (pos < size)
    {
      u8 n = msg[pos++];
      if ((n & 0xc0) == 0xc0)
	{
	  if (pos == size)
	    return 0;
	  u32 offset = ((n & 63) << 8) | msg[pos++];
	  if (offset < sizeof (dns_header_t) || offset >= limit)
	    return 0;
	  if (!next)
	    next = pos;
	  size = limit;
	  pos = limit = offset;
	  continue;
	}
      if (n > 63 || used + n >= 255 || pos + n > size)
	return 0;
      out[used++] = n;
      if (!n)
	return next ? next : pos;
      while (n--)
	{
	  if (!msg[pos])
	    return 0;
	  out[used++] = dns_lower (msg[pos++]);
	}
    }
  return 0;
}

/* Follow in-answer CNAMEs in wire order and cap the first A's TTL by
   the shortest alias lifetime. Ignore unrelated owners and glue. */
static int
answer (const u8 *msg, u32 size, u32 pos, u32 count, u8 *target, ip4_address_t *address, u32 *ttl)
{
  u8 owner[255];
  bool found = false;
  *ttl = ~0;
  while (count--)
    {
      pos = read_name (msg, size, pos, owner);
      if (!pos || pos + sizeof (dns_rr_t) > size)
	return -1;
      const dns_rr_t *rr = (const void *) (msg + pos);
      u32 len = clib_net_to_host_u16 (rr->rdlength);
      pos += sizeof (*rr);
      if (pos + len > size)
	return -1;
      if (!found && rr->class == clib_host_to_net_u16 (DNS_CLASS_IN) &&
	  !strcmp ((char *) target, (char *) owner))
	{
	  u32 seconds = clib_net_to_host_u32 (rr->ttl);
	  if (rr->type == clib_host_to_net_u16 (DNS_TYPE_CNAME))
	    {
	      if (read_name (msg, size, pos, target) != pos + len)
		return -1;
	      *ttl = clib_min (*ttl, seconds);
	    }
	  else if (rr->type == clib_host_to_net_u16 (DNS_TYPE_A))
	    {
	      if (len != sizeof (*address))
		return -1;
	      clib_memcpy (address, rr->rdata, len);
	      *ttl = clib_min (*ttl, seconds);
	      found = true;
	    }
	}
      pos += len;
    }
  return found;
}

static void
receive (vlib_main_t *vm, bootstrap_worker_t *worker, vlib_buffer_t *b)
{
  const u8 *msg = vlib_buffer_get_current (b);
  const udp_header_t *udp = (const udp_header_t *) msg - 1;
  const ip4_header_t *ip = (const void *) (b->data + vnet_buffer (b)->l3_hdr_offset);
  const dns_header_t *dns = (const void *) msg;
  u32 size = clib_net_to_host_u16 (udp->length) - sizeof (*udp);
  u8 name[255];

  if (vnet_buffer (b)->ip.fib_index != 0 || ip->src_address.as_u32 != bootstrap.server.as_u32 ||
      udp->src_port != clib_host_to_net_u16 (53) || size < sizeof (*dns) ||
      size > b->current_length || size > 512)
    goto invalid;
  u16 flags = clib_net_to_host_u16 (dns->flags);
  if ((flags & (DNS_QR | DNS_OPCODE_MASK)) != DNS_QR || dns->qdcount != clib_host_to_net_u16 (1))
    goto invalid;
  u32 pos = read_name (msg, size, sizeof (*dns), name);
  if (!pos || pos + sizeof (dns_query_t) > size)
    goto invalid;
  const dns_query_t *q = (const void *) (msg + pos);
  if (q->type != clib_host_to_net_u16 (DNS_TYPE_A) ||
      q->class != clib_host_to_net_u16 (DNS_CLASS_IN))
    goto invalid;

  uword *index = hash_get (worker->by_id, dns->id);
  if (!index)
    goto late;
  bootstrap_entry_t *entry = pool_elt_at_index (worker->entries, *index);
  if (entry->source.as_u32 != ip->dst_address.as_u32 ||
      strcmp ((char *) name, (char *) entry->name))
    goto late;
  f64 now = vlib_time_now (vm);
  if (entry->deadline <= now)
    {
      bootstrap_timeout (worker, entry);
      goto late;
    }
  ip4_address_t address = {};
  u32 ttl = 0;
  if (!(flags & (DNS_TC | DNS_RCODE_MASK)))
    {
      int result = answer (msg, size, pos + sizeof (*q), clib_net_to_host_u16 (dns->anscount), name,
			   &address, &ttl);
      if (result < 0)
	goto invalid;
      if (!result)
	ttl = 0;
    }
  bootstrap_complete (vm, worker, entry, address, ttl);
  return;

late:
  worker->late++;
  return;
invalid:
  worker->invalid++;
}

#define dns_input_counters(_)                                                                      \
  _ (I, PACKETS, LOCAL, "packets released on owner")                                               \
  _ (I, PACKETS, HANDOFF, "packets handed to owner")                                               \
  _ (E, PACKETS, HANDOFF_DROP, "owner handoff drops")

VLIB_NODE_COUNTERS_ENUM (DNS, dns_input_counters);

VLIB_NODE_FN (mihomo_dns_input_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  bootstrap_worker_t *worker = &bootstrap.workers[vm->thread_index];
  u32 *from = vlib_frame_vector_args (frame);
  u32 remote[VLIB_FRAME_SIZE], n_remote = 0, n_local = 0;
  u16 threads[VLIB_FRAME_SIZE];

  for (u32 i = 0; i < frame->n_vectors; i++)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, from[i]);
      const udp_header_t *udp = (const udp_header_t *) vlib_buffer_get_current (b) - 1;
      uword *owner = hash_get (bootstrap.owner_by_port, clib_net_to_host_u16 (udp->dst_port));
      /* A queued frame can outlive the UDP registration. */
      if (!owner)
	worker->late++;
      else if (*owner != vm->thread_index)
	{
	  threads[n_remote] = *owner;
	  remote[n_remote++] = from[i];
	  continue;
	}
      else
	receive (vm, worker, b);
      from[n_local++] = from[i];
    }
  if (n_local)
    {
      vlib_buffer_free (vm, from, n_local);
      vlib_node_increment_counter (vm, node->node_index, DNS_LOCAL, n_local);
    }
  if (n_remote)
    {
      u32 sent = vlib_buffer_enqueue_to_thread (vm, node, bootstrap.handoff_index, remote, threads,
						n_remote);
      worker->handoff_drops += n_remote - sent;
      vlib_node_increment_counter (vm, node->node_index, DNS_HANDOFF, sent);
      vlib_node_increment_counter (vm, node->node_index, DNS_HANDOFF_DROP, n_remote - sent);
    }
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (mihomo_dns_input_node) = {
  .name = "mihomo-dns-input",
  .type = VLIB_NODE_TYPE_INTERNAL,
  .vector_size = sizeof (u32),
  .counters = VLIB_NODE_COUNTERS (dns_input_counters),
};
