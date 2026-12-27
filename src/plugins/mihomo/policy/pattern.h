/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_mihomo_pattern_h
#define included_mihomo_pattern_h

#include <stdbool.h>
#include <strings.h>
#include <vppinfra/clib.h>

static inline bool
mihomo_pattern_matches (const char *name, const char *pattern)
{
  bool inclusive = pattern[0] == '+';
  bool suffix = inclusive || pattern[0] == '.';
  pattern += inclusive ? 2 : suffix;
  const char *end = name + strlen (name);
  const char *last = pattern + strlen (pattern);
  /* Match right to left so each '*' consumes exactly one nonempty label. */
  while (true)
    {
      const char *label = end;
      const char *part = last;
      while (label > name && label[-1] != '.')
	label--;
      while (part > pattern && part[-1] != '.')
	part--;
      if (end == label ||
	  (*part != '*' && (end - label != last - part || strncasecmp (label, part, last - part))))
	return false;
      if (part == pattern)
	return label == name ? inclusive || !suffix : suffix;
      if (label == name)
	return false;
      end = label - 1;
      last = part - 1;
    }
}

static inline bool
mihomo_pattern_valid (const u8 *pattern)
{
  u32 length = strnlen ((const char *) pattern, 256);
  if (!length || length == 256)
    return false;
  for (u32 i = length + 1; i < 256; i++)
    if (pattern[i])
      return false;
  u32 start = 0;
  if (*pattern == '+')
    {
      if (pattern[1] != '.')
	return false;
      start++;
    }
  if (pattern[start] == '.')
    start++;
  if (length - start > 253)
    return false;
  for (u32 i = start; i <= length; i++)
    {
      u8 c = pattern[i];
      if (!c || c == '.')
	{
	  if (i == start || i - start > 63 || pattern[start] == '-' || pattern[i - 1] == '-')
	    return false;
	  start = i + 1;
	}
      else if (c == '*' && i == start && (!pattern[i + 1] || pattern[i + 1] == '.'))
	continue;
      else if (!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') &&
	       c != '-')
	return false;
    }
  return true;
}

#endif
