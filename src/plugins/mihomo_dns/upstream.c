/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_dns/policy.h>
#include <dns/dns_packet.h>
static inline u8
dns_lower (u8 c)
{
  return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
}

bool
dns_encode_name (const char *name, u8 *wire)
{
  u32 len = strnlen (name, 254);
  if (!len || len == 254)
    return false;
  if (name[len - 1] == '.')
    len--;
  u32 start = 0;
  for (u32 i = 0; i <= len; i++)
    {
      if (i == len || name[i] == '.')
	{
	  if (i == start || i - start > 63 || name[start] == '-' || name[i - 1] == '-')
	    return false;
	  wire[start] = i - start;
	  start = i + 1;
	  continue;
	}
      u8 c = dns_lower (name[i]);
      if (!(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-')
	return false;
      wire[i + 1] = c;
    }
  wire[len + 1] = 0;
  return true;
}

u32
dns_query (const dns_worker_t *worker, const dns_entry_t *entry, u8 *msg)
{
  dns_header_t *dns = (void *) msg;
  const u8 *name = dns_entry_key (worker, entry)->name;
  u32 len = strlen ((const char *) name) + 1;
  dns_query_t *q = (void *) ((u8 *) (dns + 1) + len);
  *dns = (dns_header_t){
    .id = entry->id,
    .flags = clib_host_to_net_u16 (DNS_RD),
    .qdcount = clib_host_to_net_u16 (1),
  };
  clib_memcpy (dns + 1, name, len);
  q->type = clib_host_to_net_u16 (DNS_TYPE_A);
  q->class = clib_host_to_net_u16 (DNS_CLASS_IN);
  return sizeof (*dns) + len + sizeof (*q);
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
answer (const u8 *msg, u32 size, u32 pos, u32 count, u8 *target, ip4_address_t *address, u32 *ttl,
	bool filter)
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
      if ((!found || filter) && rr->class == clib_host_to_net_u16 (DNS_CLASS_IN) &&
	  !strcmp ((char *) target, (char *) owner))
	{
	  u32 seconds = clib_net_to_host_u32 (rr->ttl);
	  if (!found && rr->type == clib_host_to_net_u16 (DNS_TYPE_CNAME))
	    {
	      if (read_name (msg, size, pos, target) != pos + len)
		return -1;
	      *ttl = clib_min (*ttl, seconds);
	    }
	  else if (rr->type == clib_host_to_net_u16 (DNS_TYPE_A))
	    {
	      if (len != sizeof (*address))
		return -1;
	      ip4_address_t candidate;
	      clib_memcpy_fast (&candidate, rr->rdata, sizeof (candidate));
	      if (filter && dns_policy_filtered (candidate))
		return 2;
	      if (!found)
		{
		  *address = candidate;
		  *ttl = clib_min (*ttl, seconds);
		  found = true;
		}
	    }
	}
      pos += len;
    }
  return found;
}

void
dns_receive (vlib_main_t *vm, dns_worker_t *worker, ip4_address_t local, const u8 *msg, u32 size,
	     dns_entry_t *stream, u64 peers, u32 age)
{
  const dns_header_t *dns = (const void *) msg;
  u8 name[255];

  if (size < sizeof (*dns))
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

  dns_entry_t *entry = stream;
  if (!entry)
    {
      uword *index = hash_get (worker->by_id, dns->id);
      if (!index)
	goto late;
      entry = pool_elt_at_index (worker->entries, *index);
      if (entry->stream ||
	  !(peers & (1ULL << dns_peer_index (entry->resolver_id, entry->upstream))) ||
	  entry->source.as_u32 != local.as_u32)
	goto late;
    }
  else if (entry->id != dns->id)
    goto invalid;
  if (strcmp ((char *) name, (char *) dns_entry_key (worker, entry)->name) ||
      entry->deadline <= vlib_time_now (vm))
    goto late;
  if (!stream && (flags & DNS_TC) && !(flags & DNS_RCODE_MASK))
    {
      dns_stream_queue (worker, entry);
      return;
    }
  ip4_address_t address = {};
  u32 ttl = 0;
  if (!(flags & (DNS_TC | DNS_RCODE_MASK)))
    {
      int result = answer (msg, size, pos + sizeof (*q), clib_net_to_host_u16 (dns->anscount), name,
			   &address, &ttl, entry->fallback && dns_policy.lengths);
      if (result < 0)
	goto invalid;
      if (result == 2)
	{
	  dns_complete (vm, worker, entry, (ip4_address_t){}, 0, DNS_RCODE_SERVER_FAILURE, false);
	  return;
	}
      if (!result)
	ttl = 0;
    }
  u16 rcode = flags & DNS_RCODE_MASK;
  dns_complete (vm, worker, entry, address, ttl > age ? ttl - age : 0, rcode,
		(flags & DNS_TC) || (rcode && rcode != DNS_RCODE_NAME_ERROR));
  return;

late:
  dns_count (worker, late);
  return;

invalid:
  dns_count (worker, invalid);
}
