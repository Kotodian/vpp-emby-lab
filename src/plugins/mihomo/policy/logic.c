/* SPDX-License-Identifier: Apache-2.0 */
#include <mihomo/policy/domain.h>
#include <vnet/sfdp/sfdp.h>
#ifdef MIHOMO_HAVE_HS
#include <hs/hs.h>
#endif

/* Policy rows stay in wire order for readback and delta copies. The
   compiled side tables skip subtrees and keep large domain and GeoIP
   lists out of the per-flow rule walk. */
static int
compare_range (const void *left, const void *right)
{
  const domain_ip_range_t *a = left, *b = right;
  return (a->first > b->first) - (a->first < b->first);
}

/* Children of an IP set are data, never evaluated as separate nodes.
   Their first unused jump slot records the base in the packed range vector.
   Prefix maxima make a single predecessor lookup valid even for overlapping
   or duplicate CIDRs. Wire order stays intact for dumps and delta copying. */
static int
prepare_set (domain_policy_t *p, u32 first, u32 count)
{
  if (!count || count > vec_len (p->entries) - first)
    return VNET_API_ERROR_INVALID_VALUE;
  p->ends[first] = vec_len (p->ranges);
  domain_ip_range_t *ranges;
  vec_add2 (p->ranges, ranges, count);
  for (u32 i = 0; i < count; i++)
    {
      const domain_slot_t *child = p->entries + first + i;
      if ((child->kind != DOMAIN_IP && child->kind != DOMAIN_NO_RESOLVE) ||
	  child->kind != p->entries[first].kind || child->group != INDEX_INVALID)
	return VNET_API_ERROR_INVALID_VALUE;
      u32 mask = clib_net_to_host_u32 (ip4_main.fib_masks[child->len]);
      ranges[i].first = clib_net_to_host_u32 (child->address.as_u32);
      ranges[i].last = ranges[i].first | ~mask;
    }
  qsort (ranges, count, sizeof (*ranges), compare_range);
  for (u32 i = 1; i < count; i++)
    ranges[i].last = clib_max (ranges[i].last, ranges[i - 1].last);
  return 0;
}

static_always_inline bool
set_contains (const domain_policy_t *p, u32 pos, ip4_address_t address)
{
  const domain_ip_range_t *ranges = p->ranges + p->ends[pos + 1];
  u32 ip = clib_net_to_host_u32 (address.as_u32);
  u32 lo = 0, hi = p->entries[pos].domain_index;
  /* prepare_set stores the maximum end address in the last range. */
  if (ip < ranges[0].first || ip > ranges[hi - 1].last)
    return false;
  while (lo < hi)
    {
      u32 mid = (lo + hi) >> 1;
      if (ranges[mid].first <= ip)
	lo = mid + 1;
      else
	hi = mid;
    }
  return lo && ip <= ranges[lo - 1].last;
}

static int
prepare_node (domain_policy_t *p, domain_table_t *t, u32 root, u32 pos, u32 depth)
{
  if (pos >= vec_len (p->entries))
    return VNET_API_ERROR_INVALID_VALUE;
  domain_slot_t *e = p->entries + pos;
  u32 arg = e->domain_index, next = pos + 1;
  if (e->kind <= DOMAIN_REGEX)
    {
      if (arg >= vec_len (t->groups) || t->index->keys[arg].kind != e->kind)
	return VNET_API_ERROR_INVALID_VALUE;
      p->first_domain = clib_min (p->first_domain, root);
      u32 id = t->index->keys[arg].canonical;
      if (!depth)
	domain_rank_terminal (p, id, pos);
      else
	{
	  if (vec_len (p->nested) == 64)
	    return VNET_API_ERROR_LIMIT_EXCEEDED;
	  vec_add1 (p->nested, pos);
	}
      p->ends[pos] = next;
      return 0;
    }
  if ((e->group == INDEX_INVALID) != (depth != 0))
    return VNET_API_ERROR_INVALID_VALUE;
  switch (e->kind)
    {
    case DOMAIN_MATCH:
      if (depth)
	return VNET_API_ERROR_INVALID_VALUE;
      p->fallback = clib_min (p->fallback, pos);
      break;
    case DOMAIN_NETWORK:
      if (arg != IP_PROTOCOL_UDP && arg != IP_PROTOCOL_TCP)
	return VNET_API_ERROR_INVALID_VALUE;
      break;
    case DOMAIN_DST_PORT:
    case DOMAIN_SRC_PORT:
      if ((arg >> 16) > (u16) arg)
	return VNET_API_ERROR_INVALID_VALUE;
      break;
    case DOMAIN_IP:
    case DOMAIN_NO_RESOLVE:
      break;
    case DOMAIN_IP_SET:
      if (prepare_set (p, next, arg))
	return VNET_API_ERROR_INVALID_VALUE;
      next += arg;
      break;
    default:
      if (!arg || (e->kind == DOMAIN_NOT && arg != 1) || depth >= 16)
	return VNET_API_ERROR_INVALID_VALUE;
      for (u32 i = 0; i < arg; i++)
	{
	  int rv = prepare_node (p, t, root, next, depth + 1);
	  if (rv)
	    return rv;
	  next = p->ends[next];
	}
    }
  p->ends[pos] = next;
  return 0;
}

int
domain_prepare_logic (domain_policy_t *p, domain_table_t *t)
{
  u32 count = vec_len (p->entries);
  vec_validate (p->ends, count - 1);
  for (u32 i = 0; i < count; i = p->ends[i])
    {
      int rv = prepare_node (p, t, i, i, 0);
      if (rv)
	return rv;
      if (p->entries[i].kind > DOMAIN_REGEX && p->entries[i].kind != DOMAIN_MATCH)
	vec_add1 (p->roots, i);
    }
  if (p->fallback == ~0)
    return VNET_API_ERROR_INVALID_VALUE;
  dpo_id_t invalid = DPO_INVALID;
  vec_validate_init_empty (p->rules, count - 1, invalid);
  return 0;
}

typedef struct
{
  domain_policy_t *policy;
  domain_table_t *table;
  u64 matches;
} nested_scan_t;

#ifdef MIHOMO_HAVE_HS
static int
nested_hit (unsigned id, unsigned long long from, unsigned long long to, unsigned flags, void *ctx)
{
  nested_scan_t *scan = ctx;
  domain_policy_t *p = scan->policy;
  for (u32 i = 0; i < vec_len (p->nested); i++)
    {
      u32 key = p->entries[p->nested[i]].domain_index;
      if (scan->table->index->keys[key].canonical == scan->table->pattern_ids[id])
	scan->matches |= 1ULL << i;
    }
  return 0;
}
#endif

u64
domain_nested_matches (domain_policy_t *p, const char *name)
{
  if (!p->nested || !name || !*name)
    return 0;
  domain_table_t *t = domain_tables + p->table_index;
  nested_scan_t scan = { .policy = p, .table = t };
  u32 len = strlen (name);
  bool patterns = false;
  for (u32 i = 0; i < vec_len (p->nested); i++)
    {
      domain_slot_t *e = p->entries + p->nested[i];
      if (e->kind >= DOMAIN_KEYWORD)
	{
	  patterns = true;
	  continue;
	}
      domain_fib_key_t *key = t->index->keys + e->domain_index;
      if (len < key->length)
	continue;
      u32 off = len - key->length;
      if ((!off || (e->kind == DOMAIN_SUFFIX && name[off - 1] == '.')) &&
	  !strncasecmp (name + off, (const char *) t->index->strings + key->offset, key->length))
	scan.matches |= 1ULL << i;
    }
#ifdef MIHOMO_HAVE_HS
  if (patterns)
    hs_scan (t->program->database, name, len, 0, t->program->scratch[vlib_get_thread_index ()],
	     nested_hit, &scan);
#else
  ASSERT (!patterns);
#endif
  return scan.matches;
}

typedef struct
{
  domain_policy_t *policy;
  u64 matches;
  ip4_address_t address;
  u16 source, destination;
  u8 protocol;
  bool available, resolved;
} flow_match_t;

enum
{
  MISS,
  HIT,
  NEED_DNS
};

static int
evaluate_node (flow_match_t *flow, u32 pos)
{
  domain_policy_t *p = flow->policy;
  domain_slot_t *e = p->entries + pos;
  u32 arg = e->domain_index;
  switch (e->kind)
    {
    case DOMAIN_NETWORK:
      return flow->protocol == arg;
    case DOMAIN_SRC_PORT:
    case DOMAIN_DST_PORT:
      {
	u16 port = e->kind == DOMAIN_SRC_PORT ? flow->source : flow->destination;
	return port >= (arg >> 16) && port <= (u16) arg;
      }
    case DOMAIN_IP:
    case DOMAIN_NO_RESOLVE:
    case DOMAIN_IP_SET:
      if (!flow->available)
	{
	  if ((e->kind == DOMAIN_IP_SET ? e[1].kind : e->kind) == DOMAIN_NO_RESOLVE)
	    return MISS;
	  if (!flow->resolved)
	    return NEED_DNS;
	  if (!flow->address.as_u32)
	    return MISS;
	  flow->available = true;
	}
      if (e->kind != DOMAIN_IP_SET)
	return (flow->address.as_u32 & ip4_main.fib_masks[e->len]) == e->address.as_u32;
      return set_contains (p, pos, flow->address);
    case DOMAIN_AND:
    case DOMAIN_OR:
    case DOMAIN_NOT:
      for (u32 child = pos + 1; child < p->ends[pos]; child = p->ends[child])
	{
	  int result = evaluate_node (flow, child);
	  if (result == NEED_DNS)
	    return NEED_DNS;
	  if (e->kind == DOMAIN_NOT)
	    return !result;
	  if (result == (e->kind == DOMAIN_OR))
	    return result;
	}
      return e->kind == DOMAIN_AND;
    default:
      for (u32 i = 0; i < vec_len (p->nested); i++)
	if (p->nested[i] == pos)
	  return !!(flow->matches & (1ULL << i));
      return MISS;
    }
}

static_always_inline u32
evaluate_roots (flow_match_t *flow, u32 best)
{
  u32 *root;
  vec_foreach (root, flow->policy->roots)
    {
      if (*root >= best)
	break;
      int result = evaluate_node (flow, *root);
      if (result == NEED_DNS)
	return ~0;
      if (result == HIT)
	return *root;
    }
  return best;
}

/* best comes from the batched domain FIB. Only a reached resolving
   predicate can expose the real address to subsequent no-resolve tests. */
u32
domain_evaluate (domain_policy_t *p, u32 index, u32 best, u64 matches, ip4_address_t address,
		 bool mapped, bool resolved)
{
  sfdp_session_t *session = sfdp_session_at_index (index);
  sfdp_session_ip4_key_t key;
  sfdp_normalise_ip4_key (session, &key, SFDP_SESSION_KEY_PRIMARY);
  flow_match_t flow = { .policy = p,
			.matches = matches,
			.address = address,
			.source = key.ip4_key.port_lo,
			.destination = key.ip4_key.port_hi,
			.protocol = session->proto,
			.available = !mapped,
			.resolved = resolved };
  return evaluate_roots (&flow, best);
}

/* Locally originated DNS streams have no SFDP tuple or source port yet. */
u32
domain_evaluate_tcp (domain_policy_t *p, ip4_address_t address, u16 dst_port, const char *name)
{
  u32 best = name && *name ? domain_lookup (p, name) : p->fallback;
  if (!p->ends)
    {
      u32 ip = domain_ip_rank (p, address, false);
      return clib_min (ip, best);
    }
  flow_match_t flow = { .policy = p,
			.matches = domain_nested_matches (p, name),
			.address = address,
			.destination = dst_port,
			.protocol = IP_PROTOCOL_TCP,
			.available = true,
			.resolved = true };
  return evaluate_roots (&flow, best);
}
