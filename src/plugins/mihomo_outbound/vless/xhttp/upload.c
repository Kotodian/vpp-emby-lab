/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_outbound/vless/xhttp/internal.h>
#include <vppinfra/random.h>

/* One complete request fits the reserved TX FIFO, including the largest
 * accepted path and Referer. The FIFO owns its copy after atomic enqueue. */
int
xh_request (xh_flow_t *f, bool post)
{
  u8 headers[4096];
  http_headers_ctx_t ctx;
  xh_worker_t *w = xh_worker ();
  xh_parent_t *p = xh_parent_get (w, f->parent_index);
  if (!p || p->closing)
    return SESSION_E_INVALID;
  const char *host = w->origins[f->parent_index].hostname;
  u8 *path = vec_dup (f->target);
  if (post)
    path = format (path, "/%llu", f->sequence);
  vec_append (path, f->query);
  /* Xray applies padding to the normalized URL before adding path
   * metadata. Its Referer replaces any configured query. */
  u8 *ref = format (0, "https://%s", host);
  vec_add (ref, f->target, f->base_len);
  ref = format (ref, "?x_padding=");
  u32 padding = 100 + random_u32 (&w->padding_seed) % 901;
  u8 *pad;
  vec_add2 (ref, pad, padding);
  clib_memset (pad, 'X', padding);
  http_init_headers_ctx (&ctx, headers, sizeof (headers));
  int rv = http_add_header2 (&ctx, HTTP_HEADER_REFERER, (char *) ref, vec_len (ref), 1);
  vec_free (ref);
  if (rv)
    goto done;

  http_msg_t msg = { .type = HTTP_MSG_REQUEST, .method_type = post ? HTTP_REQ_POST : HTTP_REQ_GET };
  msg.data.type = HTTP_MSG_DATA_INLINE;
  msg.data.target_path_len = vec_len (path);
  msg.data.target_authority_offset = vec_len (path);
  msg.data.target_authority_len = strlen (host);
  msg.data.headers_offset = vec_len (path) + strlen (host);
  msg.data.headers_len = ctx.tail_offset;
  msg.data.body_offset = msg.data.headers_offset + msg.data.headers_len;
  msg.data.body_len = post ? vec_len (f->pending) : 0;
  msg.data.len = msg.data.body_offset + msg.data.body_len;
  svm_fifo_seg_t segs[] = {
    { (u8 *) &msg, sizeof (msg) },     { path, vec_len (path) },
    { (u8 *) host, strlen (host) },    { headers, ctx.tail_offset },
    { f->pending, msg.data.body_len },
  };
  session_t *s = session_get_from_handle (post ? f->post.session : f->get.session);
  if (svm_fifo_enqueue_segments (s->tx_fifo, segs, post ? 5 : 4, 0) != sizeof (msg) + msg.data.len)
    {
      rv = -1;
      goto done;
    }
  xh_peak (&xh_counters.peak_tx_fifo, svm_fifo_max_dequeue (s->tx_fifo));
  if (svm_fifo_set_event (s->tx_fifo))
    session_program_tx_io_evt (s->handle, SESSION_IO_EVT_TX);
done:
  vec_free (path);
  return rv;
}

/* Reserve before advancing a record nonce. Only the callback owner writes
 * pending and the POST timer cannot run until the callback returns. */
int
xh_reserve (u64 handle, u32 size, bool atomic, u8 **dst)
{
  xh_flow_t *f = xh_lookup (handle);
  if (!f || !f->ready || f->failed || f->get.eof || (atomic && size > XH_POST))
    return -1;
  u32 space = XH_POST - vec_len (f->pending);
  if (space < size)
    {
      f->writable = true;
      xh_count (&xh_counters.blocked);
      if (atomic)
	return 0;
      size = space;
    }
  if (!size)
    return 0;
  if (!vec_len (f->pending))
    f->next_post = clib_max (f->next_post, xh_now () + 0.001);
  vec_add2 (f->pending, *dst, size);
  if (!f->post_started)
    xh_arm (f, 1);
  return size;
}

int
mihomo_xhttp_write (u64 handle, const u8 *src, u32 size)
{
  if (!src && size)
    return -1;
  u8 *dst;
  int n = xh_reserve (handle, size, false, &dst);
  if (n > 0)
    clib_memcpy_fast (dst, src, n);
  return n;
}

int
xh_write_packet (u64 handle, const u8 *header, u32 hlen, const u8 *data, u32 size)
{
  if (!header || !hlen || hlen > XH_POST || size > XH_POST - hlen || (!data && size))
    return -1;
  u8 *dst;
  int n = xh_reserve (handle, hlen + size, true, &dst);
  if (n <= 0)
    return n;
  clib_memcpy_fast (dst, header, hlen);
  if (size)
    clib_memcpy_fast (dst + hlen, data, size);
  return 1;
}
