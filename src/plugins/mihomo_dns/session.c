/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_dns/stream.h>
#include <vnet/ip/ip_sas.h>
#include <sys/random.h>

/* A connectionless Session endpoint accepts replies on any RX worker.
   Only the DNS owner consumes its RX FIFO and produces its TX FIFO. */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  session_handle_t listener, datagram;
  u16 port;
  bool retry;
  f64 retry_at;
} dns_channel_t;
STATIC_ASSERT_OFFSET_OF (dns_channel_t, listener, 0);
STATIC_ASSERT_SIZEOF (dns_channel_t, CLIB_CACHE_LINE_BYTES);

/* Eight frames of 128-byte records, including the Session datagram header. */
#define DNS_UDP_RX_BURST_SIZE (256 << 10)
STATIC_ASSERT (DNS_UDP_RX_BURST_SIZE >= 8 * VLIB_FRAME_SIZE * 128, "UDP reply burst");

static dns_channel_t *channels;
static uword *udp_peers;
static u32 app_index = APP_INVALID_INDEX;
static vlib_node_registration_t dns_rx_node;

#define dns_rx_counters(_)                                                                         \
  _ (I, PACKETS, LOCAL, "datagrams read by owner")                                                 \
  _ (I, EVENTS, REMOTE, "remote owner notifications")

VLIB_NODE_COUNTERS_ENUM (DNS, dns_rx_counters);

static int
rx_ready (session_t *s)
{
  if (!(s->flags & SESSION_F_IS_CLESS))
    return dns_stream_rx (s);
  vlib_main_t *vm = vlib_get_main ();
  if (s->opaque != vm->thread_index)
    vlib_node_increment_counter (vm, dns_rx_node.index, DNS_REMOTE, 1);
  vlib_node_set_interrupt_pending (vlib_get_main_by_index (s->opaque), dns_rx_node.index);
  return 0;
}

/* Builtin apps share VPP's segments. A connectionless listener never
   accepts child sessions or initiates a connected session. */
static int
segment_event (u32 app_worker, u64 segment)
{
  return 0;
}

static int
reject_accept (session_t *s)
{
  return -1;
}

static int
attach (void)
{
  session_cb_vft_t callbacks = {
    .add_segment_callback = segment_event,
    .del_segment_callback = segment_event,
    .session_accept_callback = reject_accept,
    .session_connected_callback = dns_stream_connected,
    .session_disconnect_callback = dns_stream_close,
    .session_reset_callback = dns_stream_reset,
    .session_cleanup_callback = dns_stream_cleanup,
    .builtin_app_rx_callback = rx_ready,
  };
  u64 options[APP_OPTIONS_N_OPTIONS] = {
    [APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN | APP_OPTIONS_FLAGS_USE_GLOBAL_SCOPE,
    [APP_OPTIONS_SEGMENT_SIZE] = 1 << 20,
    [APP_OPTIONS_ADD_SEGMENT_SIZE] = 1 << 20,
    [APP_OPTIONS_RX_FIFO_SIZE] = 64 << 10,
    [APP_OPTIONS_TX_FIFO_SIZE] = 64 << 10,
  };
  vnet_app_attach_args_t a = {
    .api_client_index = ~0,
    .name = format (0, "mihomo-dns"),
    .session_cb_vft = &callbacks,
    .options = options,
  };
  int rv = vnet_application_attach (&a);
  vec_free (a.name);
  if (rv)
    return rv;
  app_index = a.app_index;
  vec_validate_aligned (channels, vlib_num_workers (), CLIB_CACHE_LINE_BYTES);
  return 0;
}

static int
listen_channel (u32 thread)
{
  dns_channel_t *channel = &channels[thread];
  u16 seed;
  if (getrandom (&seed, sizeof (seed), GRND_NONBLOCK) != sizeof (seed))
    return VNET_API_ERROR_SYSCALL_ERROR_1;
  for (u32 i = 0; i < 16384; i++)
    {
      u16 port = clib_host_to_net_u16 (49152 + ((seed + i) & 16383));
      vnet_listen_args_t args = { .app_index = app_index, .sep_ext = SESSION_ENDPOINT_CFG_NULL };
      args.sep.is_ip4 = 1;
      args.sep.transport_proto = TRANSPORT_PROTO_UDP;
      args.sep.port = !i && channel->port ? channel->port : port;
      int rv = vnet_listen (&args);
      if (rv == SESSION_E_ALREADY_LISTENING || rv == SESSION_E_PORTINUSE)
	continue;
      if (rv)
	return rv;
      app_listener_t *al = app_listener_get_w_handle (args.handle);
      session_t *s = session_get (al->cl_listeners[0], 0);
      /* A remote producer can fill several frames before the owner runs.
	 Grow only this listener's virtual limit. SVM adds chunks on enqueue. */
      if (vlib_num_workers () > 1)
	{
	  svm_fifo_set_size (s->rx_fifo, DNS_UDP_RX_BURST_SIZE);
	  if (svm_fifo_size (s->rx_fifo) < DNS_UDP_RX_BURST_SIZE)
	    {
	      vnet_unlisten_args_t undo = { .app_index = app_index, .handle = args.handle };
	      vnet_unlisten (&undo);
	      return VNET_API_ERROR_NO_MEMORY;
	    }
	}
      s->opaque = thread;
      channel->listener = args.handle;
      channel->port = args.sep.port;
      channel->datagram = session_handle (s);
      return 0;
    }
  return VNET_API_ERROR_ADDRESS_IN_USE;
}

static void
unlisten_channel (u32 thread)
{
  dns_channel_t *channel = &channels[thread];
  vnet_unlisten_args_t args = { .app_index = app_index, .handle = channel->listener };
  /* A failed nonblocking notification left no event in the Session
     queue. Let Session schedule its own close drain in that case. */
  if (channel->retry)
    svm_fifo_unset_event (session_get_from_handle_safe (channel->datagram)->tx_fifo);
  vnet_unlisten (&args);
  channel->datagram = SESSION_INVALID_HANDLE;
  channel->retry = false;
}

int
dns_channels_configure (u32 owners, dns_resolver_t *resolvers, bool datagrams, u8 changed)
{
  int rv = 0;
  if (owners && !session_main_is_enabled ())
    return VNET_API_ERROR_FEATURE_DISABLED;
  dns_endpoint_t *ep;
  for (u32 id = 0; id < DNS_MAX_RESOLVERS; id++)
    vec_foreach (ep, resolvers[id].endpoints)
      if (!mihomo_dns_main.transport_supported[ep->transport])
	return VNET_API_ERROR_UNSUPPORTED;
  if (owners && app_index == APP_INVALID_INDEX)
    {
      rv = attach ();
      if (rv)
	return rv;
    }

  /* Reserve new listeners before disposing of the live configuration. */
  u32 old = mihomo_dns_main.datagrams ? mihomo_dns_main.owners : 0;
  u32 target = datagrams ? owners : 0;
  u32 active = old;
  while (active < target)
    {
      rv = listen_channel (dns_owner_thread (active));
      if (rv)
	{
	  target = old;
	  owners = mihomo_dns_main.owners;
	  break;
	}
      active++;
    }
  while (active > target)
    unlisten_channel (dns_owner_thread (--active));
  if (!rv)
    {
      dns_stream_configure (app_index, owners, resolvers, changed);
      hash_free (udp_peers);
      if (datagrams)
	{
	  udp_peers = hash_create (0, sizeof (u64));
	  for (u32 id = 0; id < DNS_MAX_RESOLVERS; id++)
	    vec_foreach (ep, resolvers[id].endpoints)
	      if (ep->transport == DNS_UPSTREAM_UDP)
		{
		  uword key = ((u64) ep->server.as_u32 << 16) | ep->port;
		  u32 peer = dns_peer_index (id, ep - resolvers[id].endpoints);
		  uword *mask = hash_get (udp_peers, key);
		  u64 bits = mask ? *mask : 0;
		  hash_set (udp_peers, key, bits | (1ULL << peer));
		}
	}
    }
  if (!owners && app_index != APP_INVALID_INDEX)
    {
      vnet_app_detach_args_t detach = { .app_index = app_index, .api_client_index = ~0 };
      vnet_application_detach (&detach);
      app_index = APP_INVALID_INDEX;
    }
  return rv;
}

/* TX_MAIN names a connectionless session in the main pool. As in VCL,
   its TX runs on the transport CL worker when workers are configured. */
static void
notify_tx (vlib_main_t *vm, dns_channel_t *channel)
{
  svm_msg_q_t *mq = session_main_get_vpp_event_queue (transport_cl_thread ());
  channel->retry = app_send_io_evt_to_vpp (mq, session_index_from_handle (channel->datagram),
					   SESSION_IO_EVT_TX_MAIN, SVM_Q_NOWAIT) != 0;
  if (channel->retry)
    {
      channel->retry_at = vlib_time_now (vm) + 1e-3;
      if (!vlib_node_is_scheduled (vm, dns_rx_node.index))
	vlib_node_schedule (vm, dns_rx_node.index, 1e-3);
    }
}

int
dns_send (vlib_main_t *vm, dns_entry_t *entry)
{
  dns_channel_t *channel = &channels[vm->thread_index];
  dns_endpoint_t *ep = dns_entry_endpoint (entry);
  if (!ip4_sas (0, ~0, &ep->server, &entry->source))
    return VNET_API_ERROR_NO_MATCHING_INTERFACE;
  app_session_transport_t peer = {
    .is_ip4 = 1,
    .lcl_ip.ip4 = entry->source,
    .lcl_port = channel->port,
    .rmt_ip.ip4 = ep->server,
    .rmt_port = clib_host_to_net_u16 (ep->port),
  };
  u8 msg[512];
  u32 size = dns_query (&mihomo_dns_main.workers[vm->thread_index], entry, msg);
  svm_fifo_t *tx = session_get_from_handle_safe (channel->datagram)->tx_fifo;
  if (app_send_dgram_raw (tx, &peer, 0, msg, size, SESSION_IO_EVT_TX_MAIN, 0, 1) != size)
    return VNET_API_ERROR_NO_MEMORY;
  if (svm_fifo_set_event (tx))
    notify_tx (vm, channel);
  return 0;
}

VLIB_NODE_FN (dns_rx_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  dns_channel_t *channel = &channels[vm->thread_index];
  dns_worker_t *worker = &mihomo_dns_main.workers[vm->thread_index];
  if (channel->datagram == SESSION_INVALID_HANDLE)
    return 0;
  if (channel->retry)
    {
      f64 delay = channel->retry_at - vlib_time_now (vm);
      if (delay > 0)
	vlib_node_schedule (vm, node->node_index, delay);
      else
	notify_tx (vm, channel);
    }

  svm_fifo_t *rx = session_get_from_handle_safe (channel->datagram)->rx_fifo;
  /* Session publishes complete datagrams. Drain the bytes queued on entry:
     multiple input frames can share one RX event. Concurrent arrivals belong
     to the next dispatch so a busy listener cannot monopolize its owner. */
  u32 remaining = svm_fifo_max_dequeue_cons (rx);
  u32 n = 0;
  while (remaining >= sizeof (session_dgram_hdr_t))
    {
      session_dgram_hdr_t hdr;
      svm_fifo_peek (rx, 0, sizeof (hdr), (u8 *) &hdr);
      if (PREDICT_FALSE (hdr.data_length > remaining - sizeof (hdr)))
	break;
      uword key = ((u64) hdr.rmt_ip.ip4.as_u32 << 16) | clib_net_to_host_u16 (hdr.rmt_port);
      uword *mask = hash_get (udp_peers, key);
      if (!hdr.is_ip4 || !mask || hdr.data_length > 512)
	dns_count (worker, invalid);
      else
	{
	  u8 msg[512];
	  svm_fifo_peek (rx, sizeof (hdr), hdr.data_length, msg);
	  dns_receive (vm, worker, hdr.lcl_ip.ip4, msg, hdr.data_length, 0, *mask, 0);
	}
      u32 size = sizeof (hdr) + hdr.data_length;
      svm_fifo_dequeue_drop (rx, size);
      remaining -= size;
      n++;
    }
  if (PREDICT_FALSE (remaining))
    {
      /* An inconsistent Session header leaves no next datagram boundary. */
      dns_count (worker, invalid);
      svm_fifo_dequeue_drop (rx, remaining);
    }
  if (svm_fifo_max_dequeue_cons (rx))
    vlib_node_set_interrupt_pending (vm, node->node_index);
  vlib_node_increment_counter (vm, node->node_index, DNS_LOCAL, n);
  return n;
}

VLIB_REGISTER_NODE (dns_rx_node, static) = {
  .name = "mihomo-dns-rx",
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
  .counters = VLIB_NODE_COUNTERS (dns_rx_counters),
};
