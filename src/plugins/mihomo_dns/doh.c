/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo_dns/stream.h>
#include <http/http.h>

static const char mime[] = "application/dns-message";

bool
dns_doh_version (session_t *s, bootstrap_transport_t transport, bool *multiplexed)
{
  http_version_t version = http_session_get_version (s);
  *multiplexed = version != HTTP_VERSION_1;
  if (transport == BOOT_DOH3)
    return version == HTTP_VERSION_3;
  return version == HTTP_VERSION_2 || version == HTTP_VERSION_1;
}

int
dns_doh_send (session_t *s, const bootstrap_endpoint_t *ep, const u8 *query, u32 length)
{
  u8 headers[128];
  http_headers_ctx_t ctx;
  http_init_headers_ctx (&ctx, headers, sizeof (headers));
  if (http_add_header (&ctx, HTTP_HEADER_CONTENT_TYPE, mime, sizeof (mime) - 1) ||
      http_add_header (&ctx, HTTP_HEADER_ACCEPT, mime, sizeof (mime) - 1))
    return -1;

  u8 *authority = format (0, "%s", ep->hostname);
  if (ep->port != 443)
    authority = format (authority, ":%u", ep->port);
  http_msg_t msg = { .type = HTTP_MSG_REQUEST, .method_type = HTTP_REQ_POST };
  msg.data.type = HTTP_MSG_DATA_INLINE;
  msg.data.scheme = HTTP_URL_SCHEME_HTTPS;
  msg.data.target_path_len = strlen (ep->path);
  msg.data.target_authority_offset = msg.data.target_path_len;
  msg.data.target_authority_len = vec_len (authority);
  msg.data.headers_offset = msg.data.target_path_len + vec_len (authority);
  msg.data.headers_len = ctx.tail_offset;
  msg.data.body_offset = msg.data.headers_offset + ctx.tail_offset;
  msg.data.body_len = length;
  msg.data.len = msg.data.body_offset + length;

  svm_fifo_seg_t segs[] = {
    { (u8 *) &msg, sizeof (msg) },	{ (u8 *) ep->path, msg.data.target_path_len },
    { authority, vec_len (authority) }, { headers, ctx.tail_offset },
    { (u8 *) query, length },
  };
  int written = svm_fifo_enqueue_segments (s->tx_fifo, segs, ARRAY_LEN (segs), 0);
  vec_free (authority);
  return written == sizeof (msg) + msg.data.len ? 0 : -1;
}

int
dns_doh_headers (svm_fifo_t *rx, u32 *length, bool *streaming, u32 *age)
{
  http_msg_t msg;
  if (svm_fifo_dequeue (rx, sizeof (msg), (u8 *) &msg) != sizeof (msg) ||
      msg.type != HTTP_MSG_REPLY || msg.code != HTTP_STATUS_OK || !msg.data.headers_len ||
      msg.data.body_offset > svm_fifo_max_dequeue_cons (rx) ||
      msg.data.headers_offset > msg.data.body_offset ||
      msg.data.headers_len > msg.data.body_offset - msg.data.headers_offset)
    return -1;

  http_header_table_t table = {};
  http_init_header_table_buf (&table, msg);
  svm_fifo_peek (rx, msg.data.headers_offset, msg.data.headers_len, table.buf);
  http_build_header_table (&table, msg);
  const http_token_t *type = http_get_header (&table, "content-type", 12);
  bool valid = type && type->len == sizeof (mime) - 1 && !strncasecmp (type->base, mime, type->len);
  const http_token_t *cached = http_get_header (&table, "age", 3);
  if (cached)
    {
      for (u32 i = 0; i < cached->len; i++)
	{
	  u32 digit = cached->base[i] - '0';
	  if (digit > 9 || *age > (0x7fffffff - digit) / 10)
	    {
	      valid = false;
	      break;
	    }
	  *age = *age * 10 + digit;
	}
    }
  http_free_header_table (&table);
  if (!valid)
    return -1;
  svm_fifo_dequeue_drop (rx, msg.data.body_offset);
  *streaming = msg.data.type == HTTP_MSG_DATA_STREAMING;
  if (!*streaming && (msg.data.body_len < 12 || msg.data.body_len > DNS_STREAM_MAX))
    return -1;
  *length = *streaming ? DNS_STREAM_MAX : msg.data.body_len;
  return 0;
}
