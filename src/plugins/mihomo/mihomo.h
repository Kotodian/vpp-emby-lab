/* SPDX-License-Identifier: Apache-2.0 */

#ifndef included_mihomo_h
#define included_mihomo_h

#include <stdbool.h>
#include <vnet/vnet.h>

typedef struct
{
  u8 *name;
} mihomo_group_t;

typedef struct
{
  mihomo_group_t *groups;
  uword *group_by_name;
} mihomo_main_t;

extern mihomo_main_t mihomo_main;

int mihomo_group_add_del (bool is_add, const u8 *name);

#endif
