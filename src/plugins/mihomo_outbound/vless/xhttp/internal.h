/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_mihomo_xhttp_internal_h
#define included_mihomo_xhttp_internal_h

#include <vnet/session/application.h>
#include <vnet/session/application_interface.h>
#include <http/http.h>
#include <mihomo_outbound/vless/xhttp/xhttp.h>

#define XH_BATCH       16
#define XH_PARENTS     8
#define XH_FLOWS       64
#define XH_PER_PARENT  16
#define XH_FIFO	       (64 << 10)
#define XH_POST	       (32 << 10)
#define XH_INTERVAL_MS 30
#define XH_TIMEOUT     15
#define XH_IDLE	       60
#define XH_PARENT_BIT  (1U << 31)

#define foreach_xh_counter                                                                         \
  _ (parents)                                                                                      \
  _ (peak_parents)                                                                                 \
  _ (max_parents)                                                                                  \
  _ (streams)                                                                                      \
  _ (peak_streams)                                                                                 \
  _ (max_streams)                                                                                  \
  _ (peak_rx_fifo)                                                                                 \
  _ (peak_tx_fifo)                                                                                 \
  _ (allocation_failures)                                                                          \
  _ (blocked)                                                                                      \
  _ (reused)                                                                                       \
  _ (failed)                                                                                       \
  _ (timed_out)

typedef struct
{
#define _(metric) vlib_simple_counter_main_t metric;
  foreach_xh_counter
#undef _
} xh_counters_t;

extern xh_counters_t xh_counters;

/* Index zero is the transport instance. Only the owning thread updates
 * its row, including the high water marks. */
always_inline void
xh_peak (vlib_simple_counter_main_t *peak, u64 value)
{
  u32 thread = vlib_get_thread_index ();
  if (value > peak->counters[thread][0])
    vlib_set_simple_counter (peak, thread, 0, value);
}

always_inline void
xh_count (vlib_simple_counter_main_t *counter)
{
  vlib_increment_simple_counter (counter, vlib_get_thread_index (), 0, 1);
}

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  mihomo_xhttp_endpoint_t endpoint;
  u32 parent_index;
  mihomo_xhttp_notify_t notify;
  u64 cookie;
  char target[sizeof (((mihomo_xhttp_endpoint_t *) 0)->path) + 40];
  u32 base_len, target_len, query_offset, deadline;
  session_handle_t half_open;
  bool cancelled;
} xh_dial_t;

typedef enum
{
  XH_FREE,
  XH_LIVE,
  XH_CLOSING,
  XH_RETIRING,
} xh_parent_state_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  /* Reservations pin the slot until the owner publishes the flow count. */
  u32 state, count, reservations;
  bool closing;
  u64 idle_ms, members;
  session_handle_t session;
} xh_parent_t;

/* Immutable from LIVE until retirement. Paths belong to individual flows. */
typedef struct
{
  ip4_address_t ip;
  u16 port;
  char hostname[sizeof (((mihomo_xhttp_endpoint_t *) 0)->hostname)];
} xh_origin_t;

typedef struct
{
  session_handle_t session;
  u64 remaining;
  bool headers, streaming, eof;
} xh_stream_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  u64 handle, cookie;
  mihomo_xhttp_notify_t notify;
  u32 parent_index, base_len;
  xh_stream_t get;
  bool ready, readable, writable, failed, cancelled;
  bool buffered; /* Authenticated bytes still waiting for the consumer. */

  CLIB_CACHE_LINE_ALIGN_MARK (upload);
  xh_stream_t post;
  u8 *pending;
  f64 due, activity, post_started, next_post;

  u64 sequence;
  u8 *target, *query;
  f64 opened;
} xh_flow_t;

typedef struct
{
  /* Only the owner allocates. A terminal callback can return credit
   * from another worker. Main consumes only the published dial bits. */
  CLIB_CACHE_LINE_ALIGN_MARK (shared);
  u32 dial_state[XH_FLOWS];
  CLIB_CACHE_LINE_ALIGN_MARK (credits);
  u64 free_dials, pending_dials, cancellations;
  xh_parent_t parents[XH_PARENTS];

  /* Only the owner runs the timer and touches flow state. */
  CLIB_CACHE_LINE_ALIGN_MARK (local);
  u64 armed, free_flows;
  f64 next_timeout;
  int last_command;
  u32 next_timer, padding_seed;
  bool running;
  CLIB_CACHE_LINE_ALIGN_MARK (flow_data);
  xh_flow_t flows[XH_FLOWS];
  xh_origin_t origins[XH_PARENTS];
  void *commands;
} xh_worker_t;

typedef enum
{
  XH_UNUSED,
  XH_NEW,
  XH_RETRY,
  XH_RESERVED,
  XH_QUEUED,
  XH_CONNECTING,
} xh_dial_state_t;

#define XH_RETIRE_CMD XH_FLOWS
#define XH_DIAL_CMD   (XH_RETIRE_CMD + XH_PARENTS)

STATIC_ASSERT (XH_FLOWS == STRUCT_BITS_OF (xh_worker_t, free_flows), "one free bit per flow");
STATIC_ASSERT (XH_FLOWS == STRUCT_BITS_OF (xh_worker_t, free_dials), "one bit per dial");
STATIC_ASSERT_SIZEOF (xh_parent_t, CLIB_CACHE_LINE_BYTES);
STATIC_ASSERT_OFFSET_OF (xh_parent_t, state, 0);
STATIC_ASSERT_SIZEOF (xh_stream_t, 24);
STATIC_ASSERT_OFFSET_OF (xh_stream_t, session, 0);
STATIC_ASSERT_OFFSET_OF (xh_flow_t, post, CLIB_CACHE_LINE_BYTES);
STATIC_ASSERT (sizeof (xh_flow_t) % CLIB_CACHE_LINE_BYTES == 0, "flow slots share a cache line");
STATIC_ASSERT_OFFSET_OF (xh_worker_t, dial_state, 0);
STATIC_ASSERT (STRUCT_OFFSET_OF (xh_worker_t, flows) % CLIB_CACHE_LINE_BYTES == 0,
	       "unaligned flow storage");
STATIC_ASSERT (sizeof (xh_worker_t) % CLIB_CACHE_LINE_BYTES == 0, "workers share a cache line");
STATIC_ASSERT (sizeof (xh_dial_t) % CLIB_CACHE_LINE_BYTES == 0, "dial payloads share a cache line");

extern xh_dial_t *xh_dials;
extern u32 xh_connecting;
void xh_signal_manager (void);
void xh_cancel_pending (void);
void xh_dispatch (u32 owner, u32 id);

extern xh_worker_t *xh_workers;
static inline u32 *
xh_dial_state (u32 id)
{
  return &xh_workers[id / XH_FLOWS].dial_state[id % XH_FLOWS];
}

static inline xh_worker_t *
xh_worker (void)
{
  return &xh_workers[vlib_get_thread_index ()];
}

/* Parent indices are local to one worker. The manager only reads the
 * published fields, while Session callbacks resolve on the RX owner. */
static inline xh_parent_t *
xh_parent_get (xh_worker_t *w, u32 parent_index)
{
  return parent_index < XH_PARENTS ? &w->parents[parent_index] : 0;
}

static_always_inline f64
xh_now (void)
{
  return vlib_time_now (vlib_get_main ());
}

static inline xh_flow_t *
xh_lookup (u64 handle)
{
  if (!xh_workers || session_thread_from_handle (handle) != vlib_get_thread_index ())
    return 0;
  session_t *s = session_get_from_handle_if_valid (handle);
  if (!s || s->opaque >= 2 * XH_FLOWS || (s->opaque & 1))
    return 0;
  xh_flow_t *f = &xh_worker ()->flows[s->opaque / 2];
  return f->notify && !f->cancelled && f->get.session == handle ? f : 0;
}

void xh_arm (xh_flow_t *f, u32 ms);
int xh_reserve (u64 handle, u32 size, bool atomic, u8 **dst);

void xh_parent_closed (xh_parent_t *p);

void xh_release (xh_flow_t *f, mihomo_xhttp_event_t event);
int xh_request (xh_flow_t *f, bool post);
int xh_rx (session_t *s);
void xh_disconnect (session_t *s);
void xh_reset (session_t *s);
void xh_cleanup (session_t *s, session_cleanup_ntf_t ntf);
void xh_drop (session_handle_t handle);
int xh_child (xh_flow_t *f, xh_stream_t *stream);

#endif
