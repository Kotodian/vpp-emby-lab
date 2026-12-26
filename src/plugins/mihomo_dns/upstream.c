/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_dns/resolver.h>
#include <dns/dns_packet.h>
#include <vnet/ip/ip_sas.h>
#include <vnet/udp/udp_packet.h>
#include <sys/random.h>
#include <vlib/handoff.h>

/* Keep recent IDs out of circulation across slot reuse and reconfiguration. */
static int
new_id (u16 *id)
{
  static u16 recent[256];
  static u8 cursor;
  u16 candidate;
  for (int attempt = 0; attempt < 8; attempt++)
    {
      if (getrandom (&candidate, sizeof (candidate), 0) != sizeof (candidate))
	return VNET_API_ERROR_SYSCALL_ERROR_1;
      u32 i;
      for (i = 0; i < ARRAY_LEN (recent); i++)
	if (recent[i] == candidate)
	  break;
      if (i == ARRAY_LEN (recent))
	{
	  recent[cursor++] = candidate;
	  *id = candidate;
	  return 0;
	}
    }
  return VNET_API_ERROR_LIMIT_EXCEEDED;
}

int
bootstrap_send (vlib_main_t *vm, bootstrap_entry_t *entry)
{
  u32 bi;
  if (!ip4_sas (0, ~0, &bootstrap.server, &entry->source))
    return VNET_API_ERROR_NO_MATCHING_INTERFACE;
  int rv = new_id (&entry->id);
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
    .src_port = clib_host_to_net_u16 (bootstrap.port),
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

void
bootstrap_receive (vlib_buffer_t *b, f64 now)
{
  bootstrap_main_t *bm = &bootstrap;
  const u8 *msg = vlib_buffer_get_current (b);
  const udp_header_t *udp = (const udp_header_t *) msg - 1;
  const ip4_header_t *ip = (const void *) (b->data + vnet_buffer (b)->l3_hdr_offset);
  const dns_header_t *dns = (const void *) msg;
  u32 size = clib_net_to_host_u16 (udp->length) - sizeof (*udp);
  u8 name[255];

  if (vnet_buffer (b)->ip.fib_index != 0 || ip->src_address.as_u32 != bm->server.as_u32 ||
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

  bootstrap_entry_t *entry;
  vec_foreach (entry, bm->entries)
    {
      if (entry->state != MIHOMO_DNS_PENDING || entry->id != dns->id ||
	  entry->source.as_u32 != ip->dst_address.as_u32 ||
	  strcmp ((char *) name, (char *) entry->name))
	continue;
      if (entry->deadline <= now)
	{
	  bootstrap_expire (entry, now);
	  break;
	}
      ip4_address_t address;
      u32 ttl;
      int result = 0;
      if (!(flags & (DNS_TC | DNS_RCODE_MASK)))
	result = answer (msg, size, pos + sizeof (*q), clib_net_to_host_u16 (dns->anscount), name,
			 &address, &ttl);
      if (result < 0)
	goto invalid;
      if (!result || !ttl || ttl > 0x7fffffff)
	{
	  bm->failed++;
	  bootstrap_remove (entry);
	  return;
	}
      entry->address = address;
      entry->deadline = now + ttl;
      entry->state = MIHOMO_DNS_READY;
      bm->pending--;
      bm->resolved++;
      return;
    }
  bm->late++;
  return;

invalid:
  bm->invalid++;
}

/* Coalesce process wakeups and bound outstanding buffers even if more
   handoff frames arrive before the process runs. */
static void
queue_replies (vlib_main_t *vm, vlib_frame_t *frame, const u32 *generations)
{
  bootstrap_main_t *bm = &bootstrap;
  u32 *from = vlib_frame_vector_args (frame);
  u32 drops = 0;
  bool empty = vec_len (bm->replies) == 0;
  ASSERT (vm->thread_index == 0);
  for (u32 i = 0; i < frame->n_vectors; i++)
    {
      if (!bm->entries || (generations && generations[i] != bm->generation))
	bm->late++;
      else if (vec_len (bm->replies) == VLIB_FRAME_SIZE)
	bm->queue_drops++;
      else
	{
	  vec_add1 (bm->replies, from[i]);
	  continue;
	}
      from[drops++] = from[i];
    }
  if (drops)
    vlib_buffer_free (vm, from, drops);
  if (empty && vec_len (bm->replies))
    vlib_process_signal_event (vm, mihomo_dns_process_node.index, 1, 0);
}

VLIB_NODE_FN (mihomo_dns_main_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  queue_replies (vm, frame, vlib_frame_aux_args (frame));
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (mihomo_dns_main_node) = {
  .name = "mihomo-dns-main",
  .type = VLIB_NODE_TYPE_INTERNAL,
  .vector_size = sizeof (u32),
  .aux_size = sizeof (u32),
};

void
bootstrap_enable_handoff (void)
{
  /* VLIB owns queue storage for the lifetime of the node. Reuse it across
     enables. Generation tags invalidate any frames still in transit. */
  if (vlib_num_workers () && bootstrap.handoff_index == ~0)
    bootstrap.handoff_index = vlib_handoff_alloc_queues (&(vlib_handoff_alloc_queues_args_t){
      .node_index = mihomo_dns_main_node.index,
      .queue_size = VLIB_FRAME_SIZE,
    });
}

VLIB_NODE_FN (mihomo_dns_input_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  if (vm->thread_index == 0)
    queue_replies (vm, frame, 0);
  else
    {
      u16 threads[VLIB_FRAME_SIZE] = {};
      u32 generations[VLIB_FRAME_SIZE];
      clib_memset_u32 (generations, bootstrap.generation, frame->n_vectors);
      u32 sent = vlib_buffer_enqueue_to_thread_with_aux (vm, node, bootstrap.handoff_index,
							 vlib_frame_vector_args (frame),
							 generations, threads, frame->n_vectors);
      /* VLIB frees packets rejected by a full handoff queue. */
      if (sent < frame->n_vectors)
	clib_atomic_fetch_add_relax (&bootstrap.handoff_drops, frame->n_vectors - sent);
    }
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (mihomo_dns_input_node) = {
  .name = "mihomo-dns-input",
  .type = VLIB_NODE_TYPE_INTERNAL,
  .vector_size = sizeof (u32),
};
