/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <mihomo/mihomo.h>

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cache0);
  uword *active, *words;
  void *requests;
  int last;
  u32 sweep;
} mihomo_connection_owner_t;

STATIC_ASSERT_SIZEOF (mihomo_connection_owner_t, CLIB_CACHE_LINE_BYTES);
extern mihomo_connection_owner_t *mihomo_connection_owners;

void mihomo_connections_drain (void);
void mihomo_connections_init (u32 capacity);
void mihomo_connections_get (vl_api_mihomo_connections_get_t *mp);
void mihomo_connections_close (vl_api_mihomo_connections_close_t *mp);

/* Both bitmaps are preallocated. Only the SFDP owner sets or clears
   membership. The second level skips empty blocks on sparse tables. */
static_always_inline bool
mihomo_connection_set (u32 owner, u32 index, bool active)
{
  mihomo_connection_owner_t *w = mihomo_connection_owners + owner;
  u32 word = index / uword_bits;
  uword mask = (uword) 1 << (index % uword_bits);
  uword old = w->active[word];
  uword next = active ? old | mask : old & ~mask;
  if (old != next)
    {
      w->active[word] = next;
      if (!old || !next)
	clib_bitmap_set_no_check (w->words, word, !!next);
    }
  return old != next;
}
