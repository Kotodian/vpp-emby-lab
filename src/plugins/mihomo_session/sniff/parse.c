/* SPDX-License-Identifier: Apache-2.0 */
#include <mihomo_session/sniff/sniff.h>

static bool
domain (char *out, const u8 *p, u32 n)
{
  if (n && p[n - 1] == '.')
    n--;
  if (!n || n > 253)
    return false;
  u32 label = 0;
  bool numeric = true;
  for (u32 i = 0; i < n; i++)
    {
      u8 c = p[i];
      if (c >= 'A' && c <= 'Z')
	c += 'a' - 'A';
      if (c == '.')
	{
	  if (!label || p[i - 1] == '-')
	    return false;
	  label = 0;
	}
      else
	{
	  if (c < '0' || c > '9')
	    {
	      if (!(c >= 'a' && c <= 'z') && !(c == '-' && label))
		return false;
	      numeric = false;
	    }
	  if (++label > 63)
	    return false;
	}
      out[i] = c;
    }
  out[n] = 0;
  return label && !numeric && p[n - 1] != '-';
}

static sniff_result_t
http (mihomo_sniff_result_t *meta, const u8 *p, const u8 *end)
{
  const u8 *host = 0;
  u32 len = 0;
  bool request = true;
  while (p < end)
    {
      const u8 *lf = memchr (p, '\n', end - p);
      if (!lf)
	return SNIFF_MORE;
      if (lf == p || lf[-1] != '\r')
	return SNIFF_MISS;
      const u8 *last = lf - 1;
      if (request)
	{
	  const u8 *space = memchr (p, ' ', last - p);
	  if (!space || space == p || last - space < 11 || memcmp (last - 9, " HTTP/1.", 8) ||
	      (last[-1] != '1' && last[-1] != '0'))
	    return SNIFF_MISS;
	  for (const u8 *q = p; q < space; q++)
	    if ((*q < 'A' || *q > 'Z') && *q != '-')
	      return SNIFF_MISS;
	  request = false;
	}
      else if (last == p)
	return host && domain (meta->host, host, len) ? SNIFF_HTTP : SNIFF_MISS;
      else if (last - p >= 5 && !strncasecmp ((const char *) p, "host:", 5))
	{
	  if (host)
	    return SNIFF_MISS;
	  host = p + 5;
	  while (host < last && (*host == ' ' || *host == '\t'))
	    host++;
	  while (last > host && (last[-1] == ' ' || last[-1] == '\t'))
	    last--;
	  const u8 *colon = memchr (host, ':', last - host);
	  if (colon)
	    {
	      u32 port = 0;
	      for (const u8 *q = colon + 1; q < last; q++)
		{
		  if (*q < '0' || *q > '9')
		    return SNIFF_MISS;
		  port = port * 10 + *q - '0';
		  if (port > 65535)
		    return SNIFF_MISS;
		}
	      if (!port)
		return SNIFF_MISS;
	      last = colon;
	    }
	  len = last - host;
	}
      else if (*p == ' ' || *p == '\t' || !memchr (p, ':', last - p))
	return SNIFF_MISS;
      p = lf + 1;
    }
  return SNIFF_MORE;
}

static inline u32
be16 (const u8 *p)
{
  return (p[0] << 8) | p[1];
}

static sniff_result_t
client_hello (mihomo_sniff_result_t *meta, const u8 *p, const u8 *end)
{
  if (end - p < 35 || p[0] != 3 || p[34] > 32 || end - p < 35 + p[34])
    return SNIFF_MISS;
  p += 35 + p[34];
  if (end - p < 2 || !be16 (p) || (be16 (p) & 1) || end - p < 2 + be16 (p))
    return SNIFF_MISS;
  p += 2 + be16 (p);
  if (p == end || !*p || end - p < 1 + *p)
    return SNIFF_MISS;
  p += 1 + *p;
  if (end - p < 2 || end - p != 2 + be16 (p))
    return SNIFF_MISS;
  p += 2;
  const u8 *name = 0, *alpn = 0;
  while (p < end)
    {
      if (end - p < 4 || end - p < 4 + be16 (p + 2))
	return SNIFF_MISS;
      u32 type = be16 (p), len = be16 (p + 2);
      p += 4;
      if (type == 0)
	{
	  if (name || len < 6 || be16 (p) != len - 2 || p[2] || be16 (p + 3) != len - 5)
	    return SNIFF_MISS;
	  name = p + 3;
	}
      if (type == 16)
	{
	  if (alpn || len < 4 || be16 (p) != len - 2)
	    return SNIFF_MISS;
	  alpn = p + 2;
	  for (u32 i = 2; i < len; i += 1 + p[i])
	    if (!p[i] || 1 + p[i] > len - i)
	      return SNIFF_MISS;
	}
      p += len;
    }
  if (!name || !domain (meta->host, name + 2, be16 (name)))
    return SNIFF_MISS;
  if (alpn)
    {
      meta->alpn_len = *alpn;
      clib_memcpy_fast (meta->alpn, alpn + 1, *alpn);
    }
  return SNIFF_TLS;
}

/* Compact only the private peek copy. A handshake header or extension
   may straddle records independently of TCP segment boundaries. */
sniff_result_t
sniff_parse (const mihomo_sniff_t *state, mihomo_sniff_result_t *meta, u8 *data, u32 size)
{
  if (data[0] != 22)
    return state->http && data[0] >= 'A' && data[0] <= 'Z' ? http (meta, data, data + size) :
							     SNIFF_MISS;
  if (!state->tls)
    return SNIFF_MISS;
  u32 used = 0;
  for (u32 off = 0; off + 5 <= size;)
    {
      u8 *record = data + off;
      u32 n = be16 (record + 3);
      if (record[0] != 22 || record[1] != 3 || record[2] > 3 || !n || n > 16384)
	return SNIFF_MISS;
      off += 5;
      u32 available = clib_min (n, size - off);
      memmove (data + used, data + off, available);
      used += available;
      off += available;
      if (used && data[0] != 1)
	return SNIFF_MISS;
      if (used >= 4)
	{
	  u32 length = 4 + (data[1] << 16) + be16 (data + 2);
	  if (length > state->limit)
	    return SNIFF_MISS;
	  if (used >= length)
	    return client_hello (meta, data + 4, data + length);
	}
    }
  return SNIFF_MORE;
}
