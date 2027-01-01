/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_mihomo_sniff_h
#define included_mihomo_sniff_h

#include <stdbool.h>
#include <svm/svm_fifo.h>
#include <vnet/ip/ip4_packet.h>

#define MIHOMO_SNIFF_MAX 16384

/* Session owns this snapshot for the lifetime of its pair. */
typedef struct
{
  f64 deadline;
  u16 limit, seen;
  bool http, tls, override_http, override_tls;
} mihomo_sniff_t;

STATIC_ASSERT_SIZEOF (mihomo_sniff_t, 16);
STATIC_ASSERT_OFFSET_OF (mihomo_sniff_t, deadline, 0);

/* Callback-local result. Only the chosen destination survives the dial. */
typedef struct
{
  char host[254];
  u8 alpn_len;
  u8 alpn[255]; /* First offered protocol, opaque bytes. */
  bool override_destination;
} mihomo_sniff_result_t;

bool mihomo_sniff_start (mihomo_sniff_t *state, u16 port, ip4_address_t dst, const char *name);
bool mihomo_sniff_poll (mihomo_sniff_t *state, svm_fifo_t *fifo, bool fin,
			mihomo_sniff_result_t *meta);

typedef enum
{
  SNIFF_MORE,
  SNIFF_MISS,
  SNIFF_HTTP,
  SNIFF_TLS,
} sniff_result_t;

sniff_result_t sniff_parse (const mihomo_sniff_t *state, mihomo_sniff_result_t *meta, u8 *data,
			    u32 size);
#endif
