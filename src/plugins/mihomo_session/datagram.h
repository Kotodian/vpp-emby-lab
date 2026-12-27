/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <vnet/ip/ip4_inlines.h>
#include <vnet/udp/udp.h>
#include <vnet/udp/udp_inlines.h>

/* Use the connected Session's tuple for upstream traffic. Each authenticated
   datagram must remain one packet, including on paths with a smaller MTU. */
static inline bool
mihomo_udp_emit (vlib_main_t *vm, u32 ip4_lookup, vlib_frame_t **frame, ip4_address_t src,
		 u16 sport, ip4_address_t dst, u16 dport, u8 *data, u32 size)
{
  u32 bi;
  if (!vlib_buffer_alloc (vm, &bi, 1))
    return false;
  vlib_buffer_t *b = vlib_get_buffer (vm, bi), *last = b;
  vlib_buffer_chain_init (b);
  if (size && vlib_buffer_chain_append_data_with_alloc (vm, b, &last, data, size) != size)
    {
      vlib_buffer_free_one (vm, bi);
      return false;
    }
  b->flags |= VNET_BUFFER_F_LOCALLY_ORIGINATED;
  vnet_buffer (b)->sw_if_index[VLIB_RX] = 0;
  vnet_buffer (b)->sw_if_index[VLIB_TX] = 0;
  vlib_buffer_push_udp (b, sport, dport);
  vlib_buffer_push_ip4 (vm, b, &src, &dst, IP_PROTOCOL_UDP, 0);
  if (!*frame)
    *frame = vlib_get_frame_to_node (vm, ip4_lookup);
  u32 *buffers = vlib_frame_vector_args (*frame);
  buffers[(*frame)->n_vectors++] = bi;
  return true;
}
