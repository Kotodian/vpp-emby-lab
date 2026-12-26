/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_mihomo_xhttp_internal_h
#define included_mihomo_xhttp_internal_h

#include <vnet/session/application.h>
#include <vnet/session/application_interface.h>
#include <http/http.h>
#include <vppinfra/tw_timer_2t_1w_2048sl.h>
#include <mihomo_xhttp/xhttp.h>

#define XH_PARENTS     8
#define XH_FLOWS       64
#define XH_PER_PARENT  16
#define XH_FIFO	       (64 << 10)
#define XH_POST	       (32 << 10)
#define XH_INTERVAL_MS 30
#define XH_TIMEOUT     15
#define XH_IDLE	       60
#define XH_PARENT_BIT  (1U << 31)

typedef struct
{
  mihomo_xhttp_endpoint_t endpoint;
  mihomo_xhttp_notify_t notify;
  u64 cookie;
} xh_open_t;

typedef struct
{
  session_handle_t session;
  mihomo_xhttp_endpoint_t endpoint;
  u32 count;
  f64 idle_since;
  bool closing;
} xh_parent_t;

typedef struct
{
  session_handle_t session;
  u64 remaining;
  bool headers, streaming, eof;
} xh_stream_t;

typedef struct
{
  u64 handle, cookie, sequence;
  mihomo_xhttp_notify_t notify;
  xh_parent_t *parent;
  xh_stream_t get, post;
  u8 *target, *query, *pending;
  u32 base_len;
  f64 due, activity, post_started, next_post, opened;
  u32 timer;
  bool ready, readable, writable, failed, cancelled;
} xh_flow_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  xh_parent_t parents[XH_PARENTS];
  xh_flow_t flows[XH_FLOWS];
  u32 generation, dial_generation;
  tw_timer_wheel_2t_1w_2048sl_t wheel;
  bool running;
  mihomo_xhttp_stats_t stats;
} xh_worker_t;

extern xh_worker_t *xh_workers;
static inline xh_worker_t *
xh_worker (void)
{
  return &xh_workers[vlib_get_thread_index ()];
}

static inline f64
xh_now (void)
{
  return vlib_time_now (vlib_get_main ());
}

static inline xh_flow_t *
xh_lookup (u64 handle)
{
  xh_flow_t *f = &xh_worker ()->flows[handle % XH_FLOWS];
  return f->notify && !f->cancelled && f->handle == handle ? f : 0;
}

void xh_arm (xh_flow_t *f, u32 ms);
void xh_wake (void);
bool xh_scan (f64 now);

void xh_release (xh_flow_t *f, mihomo_xhttp_event_t event);
int xh_request (xh_flow_t *f, bool post);
int xh_write (u64 handle, const u8 *src, u32 size);
int xh_read (u64 handle, u8 *dst, u32 size);
int xh_rx (session_t *s);
void xh_disconnect (session_t *s);
void xh_reset (session_t *s);
void xh_cleanup (session_t *s, session_cleanup_ntf_t ntf);
void xh_drop (session_handle_t handle);
int xh_child (xh_flow_t *f, xh_stream_t *stream);

#endif
