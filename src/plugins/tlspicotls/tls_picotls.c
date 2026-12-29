#include <openssl/ssl.h>
#include <vnet/tls/tls_record.h>

#include <tlspicotls/certs.h>
#include <tlspicotls/tls_picotls.h>
#include <tlspicotls/pico_vpp_crypto.h>

picotls_main_t picotls_main;

static ptls_key_exchange_algorithm_t *default_key_exchange[] = {
#ifdef PTLS_OPENSSL_HAVE_X25519
  &ptls_openssl_x25519,
#endif
  &ptls_openssl_secp256r1,
#ifdef PTLS_OPENSSL_HAVE_SECP384R1
  &ptls_openssl_secp384r1,
#endif
#ifdef PTLS_OPENSSL_HAVE_SECP521R1
  &ptls_openssl_secp521r1,
#endif
  NULL,
};

static u32
picotls_ctx_alloc_w_thread (clib_thread_index_t thread_id)
{
  picotls_main_t *pm = &picotls_main;
  picotls_ctx_t **ctx;

  pool_get_aligned_safe (pm->ctx_pool[thread_id], ctx, CLIB_CACHE_LINE_BYTES);
  if (!(*ctx))
    *ctx = clib_mem_alloc (sizeof (picotls_ctx_t));

  clib_memset (*ctx, 0, sizeof (picotls_ctx_t));
  ptls_buffer_init (&(*ctx)->hs_output, "", 0);
  (*ctx)->ctx.c_thread_index = thread_id;
  (*ctx)->ctx.tls_ctx_engine = CRYPTO_ENGINE_PICOTLS;
  (*ctx)->ctx.app_session_handle = SESSION_INVALID_HANDLE;
  (*ctx)->timer_handle = ~0u;
  (*ctx)->ptls_ctx_idx = ctx - pm->ctx_pool[thread_id];
  return (*ctx)->ptls_ctx_idx;
}

static bool
picotls_ctx_available (void)
{
  return !pool_needs_realloc (picotls_main.ctx_pool[vlib_get_thread_index ()]);
}

static bool
picotls_ctx_reserve (u32 thread, u32 count)
{
  return session_pool_reserve_aligned (picotls_main.ctx_pool[thread], count, CLIB_CACHE_LINE_BYTES);
}

static u32
picotls_ctx_alloc (void)
{
  return picotls_ctx_alloc_w_thread (vlib_get_thread_index ());
}

#define PICOTLS_TIMER_TICK_MS 1

static void picotls_update_time (f64 now, u8 thread);

static void
picotls_start_timer (picotls_ctx_t *pc, f64 now)
{
  u32 thread = pc->ctx.c_thread_index;
  picotls_timers_t *timers = &picotls_main.timers[thread];
  /* Handshake deadlines and established RX retries never overlap. */
  i32 ms = (pc->ctx.flags & TLS_CONN_F_HS_DONE) ?
	     0 :
	     session_connect_remaining_ms (pc->ctx.connect_deadline, now);

  if (!timers->registered)
    {
      if (!timers->wheel.timers)
	tw_timer_wheel_init_2t_1w_2048sl (&timers->wheel, NULL, PICOTLS_TIMER_TICK_MS * 1e-3, ~0);
      timers->wheel.last_run_time = now;
      session_register_update_time_fn_w_thread (picotls_update_time, 1, thread);
      timers->registered = true;
    }
  u32 ticks = clib_max (ms, 0) / PICOTLS_TIMER_TICK_MS + 1;
  pc->timer_handle =
    tw_timer_start_2t_1w_2048sl (&timers->wheel, pc->ptls_ctx_idx, 0, clib_min (ticks, 2047));
  timers->active++;
}

static void
picotls_stop_timer (picotls_ctx_t *pc)
{
  pc->timer_expired = false;
  if (pc->timer_handle == ~0u)
    return;
  picotls_timers_t *timers = &picotls_main.timers[pc->ctx.c_thread_index];
  tw_timer_stop_2t_1w_2048sl (&timers->wheel, pc->timer_handle);
  pc->timer_handle = ~0u;
  timers->active--;
}

static void
picotls_update_time (f64 now, u8 thread)
{
  picotls_timers_t *timers = &picotls_main.timers[thread];
  if (!timers->active)
    {
      session_register_update_time_fn_w_thread (picotls_update_time, 0, thread);
      timers->registered = false;
      return;
    }

  /* Invalidate the whole batch before notifications can free other connections. */
  u32 *expired = tw_timer_expire_timers_2t_1w_2048sl (&timers->wheel, now);
  timers->active -= vec_len (expired);
  for (u32 i = 0; i < vec_len (expired); i++)
    {
      picotls_ctx_t *pc = picotls_main.ctx_pool[thread][expired[i]];
      pc->timer_handle = ~0u;
      pc->timer_expired = true;
    }
  for (u32 i = 0; i < vec_len (expired); i++)
    {
      if (pool_is_free_index (picotls_main.ctx_pool[thread], expired[i]))
	continue;
      picotls_ctx_t *pc = picotls_main.ctx_pool[thread][expired[i]];
      tls_ctx_t *ctx = &pc->ctx;
      if (!pc->timer_expired)
	continue;
      pc->timer_expired = false;
      if (ctx->flags & TLS_CONN_F_NO_APP_SESSION)
	continue;
      if (ctx->flags & TLS_CONN_F_HS_DONE)
	{
	  session_t *ts = session_get_from_handle_if_valid (ctx->tls_session_handle);
	  if (ts && ts->session_state != SESSION_STATE_TRANSPORT_DELETED)
	    {
	      ctx->flags &= ~TLS_CONN_F_RX_RESCHEDULED;
	      tls_add_vpp_q_builtin_rx_evt (ts);
	    }
	  continue;
	}
      if (!pc->client || !ctx->connect_deadline)
	continue;
      if (session_connect_remaining_ms (pc->ctx.connect_deadline, now) > 0)
	picotls_start_timer (pc, now);
      else
	{
	  tls_notify_app_connected (&pc->ctx, SESSION_E_TIMEDOUT);
	  tls_disconnect_transport (&pc->ctx);
	}
    }
}

static void
picotls_ctx_free (tls_ctx_t * ctx)
{
  picotls_ctx_t *ptls_ctx = (picotls_ctx_t *) ctx;

  if (!(ctx->flags & TLS_CONN_F_MIGRATED))
    {
      picotls_stop_timer (ptls_ctx);
      vec_free (ptls_ctx->rx_content);
      if (ptls_ctx->tls)
	ptls_free (ptls_ctx->tls);
      if (ptls_ctx->verifier.cert_store)
	ptls_openssl_dispose_verify_certificate (&ptls_ctx->verifier);
      if (ptls_ctx->server)
	{
	  X509_free (ptls_ctx->peer_cert);
	  picotls_server_release (ptls_ctx->server);
	}
      sk_X509_pop_free (ptls_ctx->peer_chain, X509_free);
      if (ptls_ctx->hs_output.is_allocated)
	ptls_buffer_dispose (&ptls_ctx->hs_output);
      if (ptls_ctx->client)
	{
	  picotls_dispose_config (&ptls_ctx->client->cfg);
	  clib_mem_free (ptls_ctx->client);
	}
      vec_free (ctx->srv_hostname);
      vec_free (ctx->alpn_list);
    }

  pool_put_index (picotls_main.ctx_pool[ctx->c_thread_index],
		  ptls_ctx->ptls_ctx_idx);
}

static tls_ctx_t *
picotls_ctx_get (u32 ctx_index)
{
  picotls_ctx_t **ctx;
  ctx =
    pool_elt_at_index (picotls_main.ctx_pool[vlib_get_thread_index ()],
		       ctx_index);
  return &(*ctx)->ctx;
}

static int
picotls_handshake_write (picotls_ctx_t *pc, session_t *session)
{
  svm_fifo_t *fifo = session->tx_fifo;
  ptls_buffer_t *buf = &pc->hs_output;
  int sent;

  if (!buf->off)
    return 0;
  sent = svm_fifo_enqueue (fifo, buf->off - pc->hs_offset, buf->base + pc->hs_offset);
  if (sent > 0)
    {
      pc->hs_offset += sent;
      tls_add_vpp_q_tx_evt (session);
    }
  if (pc->hs_offset == buf->off)
    {
      pc->hs_offset = buf->off = 0;
      return 0;
    }

  /* The TLS transport resumes RX on dequeue. An empty FIFO cannot notify us. */
  if (!svm_fifo_max_dequeue_prod (fifo))
    return -1;
  pc->ctx.flags |= TLS_CONN_F_HS_TX_WAIT;
  svm_fifo_add_want_deq_ntf (fifo, SVM_FIFO_WANT_DEQ_NOTIF);
  return 0;
}

static int
picotls_client_hello (ptls_on_client_hello_t *self, ptls_t *tls,
		      ptls_on_client_hello_parameters_t *params)
{
  picotls_ctx_t *pc = *ptls_get_data_ptr (tls);
  ptls_iovec_t name = params->server_name;
  u8 *list = pc->server->alpn_list;

  if (name.len)
    {
      if (memchr (name.base, 0, name.len))
	return PTLS_ALERT_ILLEGAL_PARAMETER;
      int rv = ptls_set_server_name (tls, (const char *) name.base, name.len);
      if (rv)
	return rv;
    }

  if (!vec_len (list) || !params->negotiated_protocols.count)
    return 0;

  /* The TLS core encodes the listener's protocol IDs in preference order. */
  for (u32 pos = 0; pos < vec_len (list);)
    {
      u8 len = list[pos++];
      if (!len || len > vec_len (list) - pos)
	return PTLS_ALERT_INTERNAL_ERROR;
      tls_alpn_proto_id_t id = { .base = list + pos, .len = len };
      for (size_t i = 0; i < params->negotiated_protocols.count; i++)
	{
	  ptls_iovec_t offer = params->negotiated_protocols.list[i];
	  if (offer.len > CLIB_U8_MAX)
	    return PTLS_ALERT_DECODE_ERROR;
	  tls_alpn_proto_id_t offered = { .len = offer.len, .base = offer.base };
	  if (tls_alpn_proto_id_eq (&offered, &id))
	    {
	      int rv = ptls_set_negotiated_protocol (tls, (const char *) id.base, len);
	      if (!rv)
		pc->ctx.alpn_selected = tls_alpn_proto_by_str (&id);
	      return rv;
	    }
	}
      pos += len;
    }
  return PTLS_ALERT_NO_APPLICATION_PROTOCOL;
}

static ptls_on_client_hello_t picotls_on_client_hello = {
  .cb = picotls_client_hello,
};

static ptls_key_exchange_algorithm_t *
picotls_find_group (const char *name)
{
  for (u32 i = 0; default_key_exchange[i]; i++)
    {
      ptls_key_exchange_algorithm_t *group = default_key_exchange[i];
      if (!strcasecmp (name, group->name))
	return group;
      if ((group->id == PTLS_GROUP_SECP256R1 &&
	   (!strcasecmp (name, "P-256") || !strcasecmp (name, "prime256v1"))) ||
	  (group->id == PTLS_GROUP_SECP384R1 && !strcasecmp (name, "P-384")) ||
	  (group->id == PTLS_GROUP_SECP521R1 && !strcasecmp (name, "P-521")))
	return group;
    }
  return NULL;
}

static int
picotls_profile_list (picotls_profile_t *profile, u8 *list, bool groups)
{
  u8 *copy = vec_dup (list);
  vec_terminate_c_string (copy);
  char *next = (char *) copy, *name;
  u32 count = 0;
  int rv = -1;

  while ((name = strsep (&next, ":")))
    {
      if (groups)
	{
	  ptls_key_exchange_algorithm_t *group = picotls_find_group (name);
	  if (!group || count >= ARRAY_LEN (profile->groups) - 1)
	    goto done;
	  profile->groups[count++] = group;
	}
      else
	{
	  ptls_cipher_suite_t **suite = ptls_vpp_crypto_cipher_suites;
	  while (*suite && strcmp (name, (*suite)->name))
	    suite++;
	  if (!*suite || count >= ARRAY_LEN (profile->suites) - 1)
	    goto done;
	  profile->suites[count++] = *suite;
	}
    }
  rv = 0;
done:
  vec_free (copy);
  return rv;
}

static int
picotls_init_config (tls_ctx_t *ctx, picotls_config_t *cfg)
{
  ptls_context_t *config = &cfg->ptls;
  picotls_profile_t *profile = &cfg->profile;
  config->key_exchanges = default_key_exchange;
  config->random_bytes = ptls_openssl_random_bytes;
  config->cipher_suites = ptls_vpp_crypto_cipher_suites;
  config->get_time = &ptls_get_time;

  app_tls_profile_t *prof =
    app_crypto_get_tls_profile_if_valid (ctx->crypto_owner_app_wrk_index, ctx->tls_profile_index);
  if (!prof)
    return 0;

  /* These suites support TLS 1.3 only. cipher_list applies to TLS <= 1.2. */
  if (prof->min_version > APP_TLS_VERSION_1_3 ||
      (prof->max_version && prof->max_version < APP_TLS_VERSION_1_3))
    return -1;
  if (prof->ciphersuites)
    {
      if (picotls_profile_list (profile, prof->ciphersuites, false))
	return -1;
      config->cipher_suites = profile->suites;
    }
  if (prof->groups)
    {
      if (picotls_profile_list (profile, prof->groups, true))
	return -1;
      config->key_exchanges = profile->groups;
    }
  return 0;
}

static int
picotls_start_listen (tls_ctx_t *lctx)
{
  picotls_ctx_t *listener = (picotls_ctx_t *) lctx;
  if (lctx->tls_type != TRANSPORT_PROTO_TLS)
    return -1;

  picotls_server_t *server = clib_mem_alloc (sizeof (*server));
  clib_memset (server, 0, sizeof (*server));
  server->refs = 1;
  listener->server = server;
  lctx->tls_ssl_ctx = listener->ptls_ctx_idx;
  server->alpn_list = lctx->alpn_list;
  lctx->alpn_list = NULL;
  if (picotls_init_config (lctx, &server->cfg) || picotls_init_certs (lctx, &server->cfg))
    return -1;
  server->cfg.ptls.on_client_hello = &picotls_on_client_hello;
  if (lctx->verify_cfg)
    {
      if (picotls_init_verifier (listener, &server->cfg))
	return -1;
      /* Only the static signature algorithm list is needed by the listener. */
      ptls_openssl_dispose_verify_certificate (&listener->verifier);
      listener->verifier.cert_store = NULL;
      server->cfg.ptls.require_client_authentication = 1;
    }
  return 0;
}

static int
picotls_stop_listen (tls_ctx_t *lctx)
{
  picotls_ctx_t *listener = (picotls_ctx_t *) lctx;
  clib_atomic_store_rel_n (&listener->server->stopped, true);
  return 0;
}

static void
picotls_handle_handshake_failure (tls_ctx_t * ctx)
{
  picotls_stop_timer ((picotls_ctx_t *) ctx);
  if (ctx->flags & TLS_CONN_F_NO_APP_SESSION)
    return;

  /* TCP resets a connection closed with unread data, discarding the alert. */
  session_t *ts = session_get_from_handle_if_valid (ctx->tls_session_handle);
  if (ts)
    svm_fifo_dequeue_drop_all (ts->rx_fifo);

  if (ctx->flags & TLS_CONN_F_CLIENT)
    tls_notify_app_connected (ctx, SESSION_E_TLS_HANDSHAKE);
  ctx->flags |= TLS_CONN_F_NO_APP_SESSION;
  ctx->c_s_index = SESSION_INVALID_INDEX;
  tls_disconnect_transport (ctx);
}

static void
picotls_confirm_app_close (tls_ctx_t *ctx)
{
  picotls_ctx_t *pc = (picotls_ctx_t *) ctx;
  if (!pc->close_sent && ptls_handshake_is_complete (pc->tls))
    {
      session_t *ts = session_get_from_handle (ctx->tls_session_handle);
      u8 alert[64];
      ptls_buffer_t buf;
      ptls_buffer_init (&buf, alert, sizeof (alert));
      int rv = ptls_send_alert (pc->tls, &buf, PTLS_ALERT_LEVEL_WARNING, PTLS_ALERT_CLOSE_NOTIFY);
      if (picotls_crypto_error ())
	rv = PTLS_ERROR_LIBRARY;
      if (!rv)
	rv = svm_fifo_max_enqueue_prod (ts->tx_fifo) < buf.off ||
	     svm_fifo_enqueue (ts->tx_fifo, buf.off, buf.base) != buf.off;
      ptls_buffer_dispose (&buf);
      pc->close_sent = true;
      if (PREDICT_FALSE (rv))
	{
	  tls_notify_app_io_error (ctx);
	  return;
	}
      tls_add_vpp_q_tx_evt (ts);
    }

  if (!(ctx->flags & TLS_CONN_F_APP_CLOSED))
    {
      ctx->flags &= ~TLS_CONN_F_SHUTDOWN_TRANSPORT;
      tls_shutdown_transport (ctx);
      return;
    }
  tls_disconnect_transport (ctx);
  session_transport_closed_notify (&ctx->connection);
}

static int
picotls_transport_close (tls_ctx_t * ctx)
{
  if (!(ctx->flags & TLS_CONN_F_HS_DONE))
    {
      picotls_handle_handshake_failure (ctx);
      return 0;
    }
  session_transport_closing_notify (&ctx->connection);
  session_t *ts = session_get_from_handle (ctx->tls_session_handle);
  if (ts->session_state >= SESSION_STATE_TRANSPORT_CLOSED)
    session_transport_closed_notify (&ctx->connection);
  return 0;
}

static int
picotls_transport_reset (tls_ctx_t *ctx)
{
  if (!(ctx->flags & TLS_CONN_F_HS_DONE))
    {
      picotls_handle_handshake_failure (ctx);
      return 0;
    }

  session_transport_reset_notify (&ctx->connection);
  session_transport_closed_notify (&ctx->connection);
  tls_disconnect_transport (ctx);

  return 0;
}

static int
picotls_app_close (tls_ctx_t * ctx)
{
  session_t *app_session;

  app_session = session_get_from_handle (ctx->app_session_handle);
  if (!svm_fifo_max_dequeue_cons (app_session->tx_fifo))
    picotls_confirm_app_close (ctx);

  return 0;
}

static inline void
picotls_rx_dequeue (svm_fifo_t *fifo, u32 bytes)
{
  svm_fifo_dequeue_drop (fifo, bytes);
  if (svm_fifo_needs_deq_ntf (fifo, bytes))
    {
      svm_fifo_clear_deq_ntf (fifo);
      session_program_transport_io_evt (fifo->vpp_sh, SESSION_IO_EVT_RX);
    }
}

static inline int
picotls_do_handshake (picotls_ctx_t *ptls_ctx, session_t *tcp_session)
{
  int rv = PTLS_ERROR_IN_PROGRESS, i = 0, read = 0, len;
  svm_fifo_t *tcp_rx_fifo = tcp_session->rx_fifo;
  ptls_handshake_properties_t *properties = ptls_ctx->client ? &ptls_ctx->client->properties : NULL;
  u32 n_segs = 2, max_len = 16384;
  ptls_t *tls = ptls_ctx->tls;
  svm_fifo_seg_t fs[n_segs];
  uword deq_now;

  /* picotls can already be complete while its Finished is still pending. */
  if (ptls_ctx->ctx.flags & TLS_CONN_F_RESUME)
    {
      ptls_ctx->ctx.flags &= ~TLS_CONN_F_RESUME;
      if (picotls_handshake_write (ptls_ctx, tcp_session))
	return -1;
      if (ptls_handshake_is_complete (tls) || (ptls_ctx->ctx.flags & TLS_CONN_F_HS_TX_WAIT))
	return 0;
    }

  len = svm_fifo_segments (tcp_rx_fifo, 0, fs, &n_segs, max_len);
  if (len <= 0)
    return 0;

  while (read < len && i < n_segs)
    {
      deq_now = fs[i].len;
      rv = ptls_handshake (tls, &ptls_ctx->hs_output, fs[i].data, &deq_now, properties);

      if (picotls_crypto_error () || picotls_handshake_write (ptls_ctx, tcp_session) ||
	  (!deq_now && rv == PTLS_ERROR_IN_PROGRESS))
	rv = PTLS_ERROR_LIBRARY;
      read += deq_now;

      if (!(rv == 0 || rv == PTLS_ERROR_IN_PROGRESS))
	{
	  TLS_DBG (1, "unexpected handshake error %u", rv);
	  rv = -1;
	  break;
	}

      if (!rv || (ptls_ctx->ctx.flags & TLS_CONN_F_HS_TX_WAIT))
	break;

      if (deq_now < fs[i].len)
	{
	  fs[i].data += deq_now;
	  fs[i].len -= deq_now;
	}
      else
	i++;
    }

  if (read)
    picotls_rx_dequeue (tcp_rx_fifo, read);

  return rv < 0 ? -1 : 0;
}

#define PICOTLS_RX_OK	       0
#define PICOTLS_RX_ERROR       -1
#define PICOTLS_RX_PEER_CLOSED 1
#define PICOTLS_RX_BLOCKED     2

/* ptls_receive() folds PTLS_ERROR_IN_PROGRESS into 0, so anything non-zero is
 * either a peer close_notify or a fatal protocol error. Both are driven by
 * what the peer put on the wire and must never abort the data plane. */
static inline int
picotls_rx_error (int ret)
{
  if (ret == PTLS_ERROR_CLASS_PEER_ALERT + PTLS_ALERT_CLOSE_NOTIFY)
    return PICOTLS_RX_PEER_CLOSED;

  TLS_DBG (1, "ptls_receive error %d (class 0x%x alert %u)", ret, PTLS_ERROR_GET_CLASS (ret),
	   ret & 0xff);
  return PICOTLS_RX_ERROR;
}

/* ptls_buffer_dispose() clears buf->base for buf->off bytes whether or not
 * picotls owns that memory. Disposing a buffer that still points into a fifo
 * would wipe the record we just wrote there, so only dispose buffers picotls
 * allocated for itself. */
static inline void
picotls_buf_dispose (ptls_buffer_t *buf)
{
  if (buf->is_allocated)
    ptls_buffer_dispose (buf);
}

static inline u32
picotls_copy_to_fifo (const u8 *src, u32 len, svm_fifo_seg_t *fs, u32 *idx, u32 n_segs)
{
  while (len && *idx < n_segs)
    {
      svm_fifo_seg_t *seg = &fs[*idx];
      u32 n = clib_min (len, seg->len);
      clib_memcpy_fast (seg->data, src, n);
      src += n;
      len -= n;
      seg->data += n;
      seg->len -= n;
      if (!seg->len)
	(*idx)++;
    }
  return len;
}

/* Under segment pressure, try a smaller allocation before using just the
 * current tail. The tail alone may be too short for a TLS record header. */
static inline int
picotls_provision_chunks (svm_fifo_t *fifo, svm_fifo_seg_t *fs, u32 n_segs, u32 len)
{
  int rv = svm_fifo_provision_chunks (fifo, fs, n_segs, len);
  if (PREDICT_TRUE (rv != SVM_FIFO_EGROW))
    return rv;

  u32 chunk = svm_fifo_max_write_chunk (fifo);
  u32 retry = clib_min (len, 2048);
  if (chunk < retry)
    {
      rv = svm_fifo_provision_chunks (fifo, fs, n_segs, retry);
      if (rv != SVM_FIFO_EGROW)
	return rv;
    }
  return chunk ? svm_fifo_provision_chunks (fifo, fs, n_segs, clib_min (chunk, len)) : rv;
}

/* Report delivered plaintext separately from the RX status. */
static int
ptls_tcp_to_app_write (picotls_ctx_t *ptls_ctx, svm_fifo_t *app_rx_fifo, svm_fifo_t *tcp_rx_fifo,
		       u32 *n_wrote)
{
  const u32 record_size = sizeof (tls_record_header_t) + TLS13_FRAGMENT_MAX_ENC_LEN;
  u32 ai = 0, thread_index, left, wrote = 0;
  ptls_buffer_t buf;
  int ret, i = 0, read = 0, tcp_len, n_fs_app;
  int rv = PICOTLS_RX_OK;
  u32 n_segs = 4, max_len = 1 << 16;
  svm_fifo_seg_t tcp_fs[n_segs], app_fs[n_segs];
  picotls_main_t *pm = &picotls_main;
  uword deq_now;

  *n_wrote = 0;
  thread_index = ptls_ctx->ctx.c_thread_index;

  max_len = clib_min (max_len, svm_fifo_max_enqueue_prod (app_rx_fifo));
  if (!vec_len (ptls_ctx->rx_content) && svm_fifo_is_empty_cons (tcp_rx_fifo))
    return PICOTLS_RX_OK;
  if (!max_len)
    return PICOTLS_RX_BLOCKED;
  n_fs_app = picotls_provision_chunks (app_rx_fifo, app_fs, n_segs, max_len);
  if (PREDICT_FALSE (n_fs_app <= 0))
    return svm_fifo_is_empty_prod (app_rx_fifo) ? PICOTLS_RX_ERROR : PICOTLS_RX_BLOCKED;

  if (vec_len (ptls_ctx->rx_content))
    {
      u32 offset = ptls_ctx->rx_offset;
      u32 pending = vec_len (ptls_ctx->rx_content) - offset;
      left = picotls_copy_to_fifo (ptls_ctx->rx_content + offset, pending, app_fs, &ai, n_fs_app);
      wrote = pending - left;
      if (left)
	{
	  ptls_ctx->rx_offset += wrote;
	  goto do_checks;
	}
      vec_reset_length (ptls_ctx->rx_content);
      ptls_ctx->rx_offset = 0;
    }

  tcp_len = svm_fifo_segments (tcp_rx_fifo, 0, tcp_fs, &n_segs, max_len);
  if (tcp_len <= 0)
    goto do_checks;

  while (ai < n_fs_app && read < tcp_len)
    {
      deq_now = clib_min (tcp_fs[i].len, tcp_len - read);
      /* A single byte can finish a record buffered by picotls. Reserve the
       * full encrypted record, including the header, even for short reads. */
      if (app_fs[ai].len >= record_size)
	ptls_buffer_init (&buf, app_fs[ai].data, app_fs[ai].len);
      else
	{
	  vec_validate (pm->rx_bufs[thread_index], record_size - 1);
	  ptls_buffer_init (&buf, pm->rx_bufs[thread_index], record_size);
	}

      ret = ptls_receive (ptls_ctx->tls, &buf, tcp_fs[i].data, &deq_now);
      if (picotls_crypto_error ())
	ret = PTLS_ERROR_LIBRARY;
      if (PREDICT_FALSE (ret))
	{
	  picotls_buf_dispose (&buf);
	  rv = picotls_rx_error (ret);
	  read += deq_now;
	  goto do_checks;
	}

      if (buf.base == app_fs[ai].data)
	{
	  wrote += buf.off;
	  app_fs[ai].len -= buf.off;
	  app_fs[ai].data += buf.off;
	  if (!app_fs[ai].len)
	    ai++;
	}
      else
	{
	  left = picotls_copy_to_fifo (buf.base, buf.off, app_fs, &ai, n_fs_app);
	  wrote += buf.off - left;
	  /* Only the undelivered suffix must outlive the worker scratch buffer. */
	  if (left)
	    vec_add (ptls_ctx->rx_content, buf.base + buf.off - left, left);
	  picotls_buf_dispose (&buf);
	}

      ASSERT (deq_now <= tcp_fs[i].len);
      read += deq_now;
      if (deq_now < tcp_fs[i].len)
	{
	  tcp_fs[i].data += deq_now;
	  tcp_fs[i].len -= deq_now;
	}
      else
	i++;
    }

do_checks:

  if (read)
    picotls_rx_dequeue (tcp_rx_fifo, read);

  if (wrote)
    svm_fifo_enqueue_nocopy (app_rx_fifo, wrote);

  *n_wrote = wrote;
  return rv;
}

static inline int
picotls_ctx_read (tls_ctx_t *ctx, session_t *tcp_session)
{
  picotls_ctx_t *ptls_ctx = (picotls_ctx_t *) ctx;
  svm_fifo_t *tcp_rx_fifo;
  session_t *app_session;
  u32 wrote;
  int rv;

  if (PREDICT_FALSE (!(ctx->flags & TLS_CONN_F_HS_DONE)))
    {
      if (ctx->flags & TLS_CONN_F_HS_TX_WAIT)
	return 0;
      if (picotls_do_handshake (ptls_ctx, tcp_session) < 0)
	{
	  picotls_handle_handshake_failure (ctx);
	  return -1;
	}

      if (ctx->flags & TLS_CONN_F_HS_TX_WAIT)
	return 0;
      if (!ptls_handshake_is_complete (ptls_ctx->tls))
	{
	  if (svm_fifo_max_dequeue (tcp_session->rx_fifo))
	    tls_add_vpp_q_builtin_rx_evt (tcp_session);
	  return 0;
	}

      ptls_buffer_dispose (&ptls_ctx->hs_output);
      if (ptls_is_server (ptls_ctx->tls))
	{
	  if ((ctx->flags & TLS_CONN_F_PASSIVE_CLOSE) ||
	      clib_atomic_load_acq_n (&ptls_ctx->server->stopped))
	    {
	      picotls_handle_handshake_failure (ctx);
	      return -1;
	    }
	  if (tls_notify_app_accept (ctx))
	    {
	      ctx->flags |= TLS_CONN_F_NO_APP_SESSION;
	      ctx->c_s_index = SESSION_INVALID_INDEX;
	      tls_disconnect_transport (ctx);
	      return -1;
	    }
	}
      else
	{
	  picotls_stop_timer (ptls_ctx);
	  if (tls_notify_app_connected (ctx, SESSION_E_NONE))
	    {
	      tls_disconnect_transport (ctx);
	      return -1;
	    }
	}
      ctx->flags |= TLS_CONN_F_HS_DONE;

      /* Notifying the application can grow the session pool. */
      tcp_session = session_get_from_handle (ctx->tls_session_handle);
      if (!svm_fifo_max_dequeue (tcp_session->rx_fifo))
	return 0;
    }

  if (PREDICT_FALSE (ptls_ctx->timer_handle != ~0u || ptls_ctx->timer_expired))
    picotls_stop_timer (ptls_ctx);
  tcp_rx_fifo = tcp_session->rx_fifo;
  app_session = session_get_from_handle (ctx->app_session_handle);
  rv = ptls_tcp_to_app_write (ptls_ctx, app_session->rx_fifo, tcp_rx_fifo, &wrote);

  if (wrote)
    tls_notify_app_enqueue (ctx, app_session);

  /* Logical space does not guarantee a writable chunk under segment
   * pressure. TLS has no app dequeue callback, so retry on the worker timer. */
  if (PREDICT_FALSE (rv == PICOTLS_RX_BLOCKED))
    {
      if (ctx->flags & TLS_CONN_F_PASSIVE_CLOSE)
	ctx->flags |= TLS_CONN_F_RX_RESCHEDULED;
      picotls_start_timer (ptls_ctx, vlib_time_now (vlib_get_main ()));
      return 0;
    }

  /* The peer sent us a close_notify or something we cannot parse. Tear the
   * session down rather than asserting, this input is peer controlled. */
  if (PREDICT_FALSE (rv != PICOTLS_RX_OK))
    {
      if (rv == PICOTLS_RX_PEER_CLOSED)
	session_transport_closing_notify (&ctx->connection);
      else
	tls_notify_app_io_error (ctx);
      return 0;
    }

  if (vec_len (ptls_ctx->rx_content) || svm_fifo_max_dequeue (tcp_rx_fifo))
    tls_add_vpp_q_builtin_rx_evt (tcp_session);

  return wrote;
}

/* ptls_send can emit a KeyUpdate before the application records. */
#define PICOTLS_KEY_UPDATE_SIZE 5

static inline u32
ptls_compute_deq_len (u32 record_overhead, u32 dst_chunk, u32 src_chunk, u32 dst_space,
		      u8 *is_nocopy)
{
  u32 control = record_overhead + PICOTLS_KEY_UPDATE_SIZE;
  *is_nocopy = dst_chunk >= clib_min (8192, src_chunk + record_overhead + control);
  u32 space = (*is_nocopy ? dst_chunk : dst_space) - control;
  u32 len = clib_min (src_chunk, space);
  u32 records = (len + TLS_FRAGMENT_MAX_LEN - 1) / TLS_FRAGMENT_MAX_LEN;
  return clib_min (len, space - records * record_overhead);
}

static int
ptls_app_to_tcp_write (picotls_ctx_t *ptls_ctx, session_t *app_session, svm_fifo_t *tcp_tx_fifo,
		       u32 max_len)
{
  u32 wrote = 0, max_enq, thread_index, app_buf_len, left, ti = 0;
  int read = 0, rv, i = 0, len, n_tcp_segs = 4, deq_len;
  u32 n_app_segs = 2, min_chunk = 2048;
  svm_fifo_seg_t app_fs[n_app_segs], tcp_fs[n_tcp_segs];
  picotls_main_t *pm = &picotls_main;
  ptls_buffer_t _buf, *buf = &_buf;
  svm_fifo_t *app_tx_fifo;
  u8 is_nocopy, *app_buf;
  u32 first_chunk_len;
  u32 record_overhead = ptls_get_record_overhead (ptls_ctx->tls);
  u32 overhead = 2 * record_overhead + PICOTLS_KEY_UPDATE_SIZE;

  thread_index = app_session->thread_index;
  app_tx_fifo = app_session->tx_fifo;

  len = svm_fifo_segments (app_tx_fifo, 0, app_fs, &n_app_segs, max_len);
  if (len <= 0)
    return 0;

  /* Provision only available space. ptls_compute_deq_len accounts for
   * record overhead when the FIFO cannot fit the whole plaintext burst. */
  u32 extra_records = (len - 1) / TLS_FRAGMENT_MAX_LEN;
  /* Leave room for the two-byte close_notify alert on shutdown. */
  u32 space = clib_min (svm_fifo_max_enqueue_prod (tcp_tx_fifo) - record_overhead - 2,
			len + overhead + extra_records * record_overhead);
  n_tcp_segs = picotls_provision_chunks (tcp_tx_fifo, tcp_fs, n_tcp_segs, space);
  if (n_tcp_segs <= 0)
    return 0;

  while ((left = len - read) && ti < n_tcp_segs)
    {
      /* If we wrote something and are left with few bytes, postpone write
       * as we may be able to encrypt a bigger chunk next time */
      if (wrote && left < min_chunk)
	break;

      max_enq = tcp_fs[ti].len;
      max_enq += ti < (n_tcp_segs - 1) ? tcp_fs[ti + 1].len : 0;
      if (max_enq <= overhead)
	break;

      /* Only advance to the second chunk if the first fits in this record. */
      if (app_fs[i].len < min_chunk && min_chunk < left && max_enq >= min_chunk + overhead)
	{
	  app_buf_len = app_fs[i].len + app_fs[i + 1].len;
	  /* Read the vector only after vec_validate, it is NULL the first
	   * time this thread gets here and may move when it grows. */
	  vec_validate (pm->app_bufs[thread_index], app_buf_len);
	  app_buf = pm->app_bufs[thread_index];
	  clib_memcpy_fast (app_buf, app_fs[i].data, app_fs[i].len);
	  clib_memcpy_fast (app_buf + app_fs[i].len, app_fs[i + 1].data,
			    app_buf_len - app_fs[i].len);
	  first_chunk_len = app_fs[i].len;
	  i += 1;
	}
      else
	{
	  app_buf = app_fs[i].data;
	  app_buf_len = app_fs[i].len;
	  first_chunk_len = 0;
	}

      deq_len =
	ptls_compute_deq_len (record_overhead, tcp_fs[ti].len, app_buf_len, max_enq, &is_nocopy);
      if (is_nocopy)
	ptls_buffer_init (buf, tcp_fs[ti].data, tcp_fs[ti].len);
      else
	{
	  vec_validate (pm->tx_bufs[thread_index], max_enq);
	  ptls_buffer_init (buf, pm->tx_bufs[thread_index], max_enq);
	}

      rv = ptls_send (ptls_ctx->tls, buf, app_buf, deq_len);
      if (PREDICT_FALSE (picotls_crypto_error () || rv || buf->off > max_enq))
	{
	  picotls_buf_dispose (buf);
	  return -1;
	}

      wrote += buf->off;
      if (buf->base == tcp_fs[ti].data)
	{
	  tcp_fs[ti].len -= buf->off;
	  tcp_fs[ti].data += buf->off;
	  if (!tcp_fs[ti].len)
	    ti++;
	}
      else
	{
	  left = picotls_copy_to_fifo (buf->base, buf->off, tcp_fs, &ti, n_tcp_segs);
	  picotls_buf_dispose (buf);
	  ASSERT (!left);
	}

      read += deq_len;
      ASSERT (deq_len >= first_chunk_len);

      if (deq_len == app_buf_len)
	{
	  i += 1;
	}
      else
	{
	  app_fs[i].len -= deq_len - first_chunk_len;
	  app_fs[i].data += deq_len - first_chunk_len;
	}
    }

  if (read)
    svm_fifo_dequeue_drop (app_tx_fifo, read);

  if (wrote)
    {
      svm_fifo_enqueue_nocopy (tcp_tx_fifo, wrote);
      if (svm_fifo_set_event (tcp_tx_fifo))
	session_program_tx_io_evt (tcp_tx_fifo->vpp_sh, SESSION_IO_EVT_TX);
    }

  return read;
}

static inline int
picotls_ctx_write (tls_ctx_t *ctx, session_t *app_session, transport_send_params_t *sp)
{
  picotls_ctx_t *pc = (picotls_ctx_t *) ctx;
  session_t *tcp_session = session_get_from_handle (ctx->tls_session_handle);
  svm_fifo_t *fifo = tcp_session->tx_fifo;
  u32 threshold = clib_min (svm_fifo_size (fifo) / 2, TLSP_MIN_ENQ_SPACE);
  u32 space = svm_fifo_max_enqueue_prod (fifo);
  u32 len = clib_min (svm_fifo_max_dequeue_cons (app_session->tx_fifo), sp->max_burst_size);
  int read = 0;

  if (len && space >= clib_min (threshold, 2048))
    {
      read = ptls_app_to_tcp_write (pc, app_session, fifo, clib_min (len, space));
      /* With an empty TCP FIFO no dequeue can wake us after a failed grow. */
      if (PREDICT_FALSE (read < 0 || (!read && svm_fifo_is_empty_prod (fifo))))
	{
	  sp->flags |= TRANSPORT_SND_F_DESCHED;
	  tls_notify_app_io_error (ctx);
	  return 0;
	}
    }

  if (svm_fifo_max_enqueue_prod (fifo) < threshold || (len && !read))
    {
      svm_fifo_add_want_deq_ntf (fifo, SVM_FIFO_WANT_DEQ_NOTIF);
      transport_connection_deschedule (&ctx->connection);
      sp->flags |= TRANSPORT_SND_F_DESCHED;
    }

  if (ctx->flags & (TLS_CONN_F_APP_CLOSED | TLS_CONN_F_SHUTDOWN_TRANSPORT))
    picotls_app_close (ctx);

  /* The session layer accounts for plaintext and notifies the app. */
  return read;
}

static int
picotls_ctx_init_server (tls_ctx_t * ctx)
{
  picotls_ctx_t *ptls_ctx = (picotls_ctx_t *) ctx;
  picotls_ctx_t *listener = picotls_main.ctx_pool[0][ctx->tls_ssl_ctx];

  ptls_ctx->server = listener->server;
  clib_atomic_add_fetch (&ptls_ctx->server->refs, 1);
  /* Pin the current trust store for this handshake, including CRL updates
   * made after listen. The listener's ptls configuration stays immutable. */
  if (ctx->verify_cfg && picotls_init_verifier (ptls_ctx, NULL))
    return -1;
  ptls_ctx->tls = ptls_new (&ptls_ctx->server->cfg.ptls, 1);
  if (!ptls_ctx->tls)
    return -1;
  *ptls_get_data_ptr (ptls_ctx->tls) = ptls_ctx;
  return 0;
}

static int
picotls_client_extension (ptls_on_extension_t *self, ptls_t *tls, uint8_t message, uint16_t type,
			  ptls_iovec_t data)
{
  picotls_ctx_t *pc = *ptls_get_data_ptr (tls);
  picotls_client_t *client = pc->client;

  if (message == PTLS_HANDSHAKE_TYPE_SERVER_HELLO && type == TLSEXT_TYPE_key_share && data.len >= 2)
    {
      u16 id = clib_net_to_host_u16 (clib_mem_unaligned (data.base, u16));
      for (u32 i = 0; client->cfg.ptls.key_exchanges[i]; i++)
	if (client->cfg.ptls.key_exchanges[i]->id == id)
	  {
	    client->group = client->cfg.ptls.key_exchanges[i]->name;
	    break;
	  }
      return 0;
    }

  if (message != PTLS_HANDSHAKE_TYPE_ENCRYPTED_EXTENSIONS ||
      type != TLSEXT_TYPE_application_layer_protocol_negotiation)
    return 0;

  /* The server must select exactly one of the offered opaque protocol IDs.
   * Check the wire length here, before picotls converts it to a C string. */
  if (data.len < 4 || data.base[2] != data.len - 3)
    return PTLS_ALERT_DECODE_ERROR;

  tls_alpn_proto_id_t selected = { .len = data.base[2], .base = data.base + 3 };
  for (size_t i = 0; i < client->properties.client.negotiated_protocols.count; i++)
    {
      ptls_iovec_t offered = client->protocols[i];
      if (offered.len > CLIB_U8_MAX)
	return PTLS_ALERT_INTERNAL_ERROR;
      tls_alpn_proto_id_t id = { .len = offered.len, .base = offered.base };
      if (tls_alpn_proto_id_eq (&selected, &id))
	{
	  pc->ctx.alpn_selected = tls_alpn_proto_by_str (&id);
	  return 0;
	}
    }
  return PTLS_ALERT_NO_APPLICATION_PROTOCOL;
}

static ptls_on_extension_t picotls_on_extension = {
  .cb = picotls_client_extension,
};

static int
picotls_ctx_init_client (tls_ctx_t *ctx)
{
  picotls_ctx_t *pc = (picotls_ctx_t *) ctx;
  const char *name = (const char *) ctx->srv_hostname;
  int rv;

  if (ctx->tls_type != TRANSPORT_PROTO_TLS)
    return -1;

  if ((ctx->verify_cfg & TLS_VERIFY_F_HOSTNAME) && (!name || !name[0]))
    return -1;

  picotls_client_t *client = pc->client = clib_mem_alloc (sizeof (*client));
  clib_memset (client, 0, sizeof (*client));
  if (picotls_init_config (ctx, &client->cfg) ||
      (ctx->ckpair_index && ctx->ckpair_index != SESSION_INVALID_INDEX &&
       picotls_init_certs (ctx, &client->cfg)))
    return -1;
  client->cfg.ptls.on_extension = &picotls_on_extension;
  if (picotls_init_verifier (pc, &client->cfg))
    return -1;

  size_t count = 0;
  for (size_t pos = 0; pos < vec_len (ctx->alpn_list);)
    {
      u8 len = ctx->alpn_list[pos++];
      if (!len || len > vec_len (ctx->alpn_list) - pos || count == ARRAY_LEN (client->protocols))
	return -1;
      client->protocols[count++] = ptls_iovec_init (ctx->alpn_list + pos, len);
      pos += len;
    }
  client->properties.client.negotiated_protocols.list = client->protocols;
  client->properties.client.negotiated_protocols.count = count;

  pc->tls = ptls_new (&client->cfg.ptls, 0);
  if (!pc->tls)
    return -1;
  *ptls_get_data_ptr (pc->tls) = pc;
  if (name && name[0] && !ptls_server_name_is_ipaddr (name) &&
      ptls_set_server_name (pc->tls, name, 0))
    return -1;

  rv = ptls_handshake (pc->tls, &pc->hs_output, NULL, NULL, &client->properties);
  if (picotls_crypto_error () || rv != PTLS_ERROR_IN_PROGRESS || !pc->hs_output.off)
    return -1;
  rv = picotls_handshake_write (pc, session_get_from_handle (ctx->tls_session_handle));
  if (!rv && ctx->connect_deadline)
    picotls_start_timer (pc, vlib_time_now (vlib_get_main ()));
  return rv;
}

static tls_ctx_t *
picotls_ctx_get_w_thread (u32 ctx_index, u8 thread_index)
{
  picotls_ctx_t **ctx;
  ctx = pool_elt_at_index (picotls_main.ctx_pool[thread_index], ctx_index);
  return &(*ctx)->ctx;
}

static int
picotls_ctx_attribute (tls_ctx_t *ctx, u8 is_get, transport_endpt_attr_t *attr)
{
  picotls_ctx_t *pc = (picotls_ctx_t *) ctx;
  if (!is_get || !pc->tls)
    return -1;

  if (attr->type == TRANSPORT_ENDPT_ATTR_TLS_SERVER_NAME)
    {
      const char *name = ptls_get_server_name (pc->tls);
      attr->tls_server_name = name ? format (0, "%s", name) : NULL;
      return 0;
    }
  if (attr->type == TRANSPORT_ENDPT_ATTR_TLS_PROFILE_INFO)
    {
      tls_profile_info_t *info = &attr->tls_profile_info;
      ptls_cipher_suite_t *suite = ptls_get_cipher (pc->tls);
      *info = (tls_profile_info_t) { .tls_version = ptls_get_protocol_version (pc->tls) };
      if (suite && suite->name)
	info->cipher = format (0, "%s", suite->name);
      if (pc->client && pc->client->group)
	info->key_agreement = format (0, "%s", pc->client->group);
      if (pc->signature)
	info->signature_algo = format (0, "%s", pc->signature);
      return 0;
    }
  if (attr->type != TRANSPORT_ENDPT_ATTR_TLS_PEER_CERT)
    return -1;

  tls_cert_t *peer = &attr->tls_peer_cert;
  u32 requested = peer->flags ? peer->flags : TLS_CERT_F_LEAF;
  *peer = (tls_cert_t) { 0 };
  if ((requested & TLS_CERT_F_LEAF) && pc->peer_cert)
    {
      peer->cert = pc->peer_cert;
      peer->flags |= TLS_CERT_F_LEAF;
    }
  if ((requested & TLS_CERT_F_CHAIN) && sk_X509_num (pc->peer_chain) > 0)
    {
      peer->chain = pc->peer_chain;
      peer->flags |= TLS_CERT_F_CHAIN;
    }
  return peer->flags ? 0 : -1;
}

/* The TLS startup configuration is parsed after plugin initialization. */
static clib_error_t *
picotls_main_loop_enter (vlib_main_t *vm)
{
  if (picotls_reinit_ca_chain ())
    clib_warning ("failed to initialize picotls CA chain");
  return 0;
}

VLIB_MAIN_LOOP_ENTER_FUNCTION (picotls_main_loop_enter) = {
  .runs_before = VLIB_INITS ("start_workers"),
};

static const tls_engine_vft_t picotls_engine = {
  .ctx_available = picotls_ctx_available,
  .ctx_reserve = picotls_ctx_reserve,
  .ctx_alloc = picotls_ctx_alloc,
  .ctx_alloc_w_thread = picotls_ctx_alloc_w_thread,
  .ctx_free = picotls_ctx_free,
  .ctx_get = picotls_ctx_get,
  .ctx_get_w_thread = picotls_ctx_get_w_thread,
  .ctx_start_listen = picotls_start_listen,
  .ctx_stop_listen = picotls_stop_listen,
  .ctx_init_server = picotls_ctx_init_server,
  .ctx_init_client = picotls_ctx_init_client,
  .ctx_read = picotls_ctx_read,
  .ctx_write = picotls_ctx_write,
  .ctx_transport_close = picotls_transport_close,
  .ctx_transport_reset = picotls_transport_reset,
  .ctx_app_close = picotls_app_close,
  .ctx_app_shutdown = picotls_app_close,
  .ctx_attribute = picotls_ctx_attribute,
  .ctx_reinit_cachain = picotls_reinit_ca_chain,
};

static clib_error_t *
tls_picotls_init (vlib_main_t * vm)
{
  vlib_thread_main_t *vtm = vlib_get_thread_main ();
  picotls_main_t *pm = &picotls_main;
  u32 num_threads;

  num_threads = 1 + vtm->n_threads;

  vec_validate (pm->ctx_pool, num_threads - 1);
  vec_validate (pm->timers, num_threads - 1);
  vec_validate (pm->ca_cache, num_threads - 1);
  vec_validate (pm->rx_bufs, num_threads - 1);
  vec_validate (pm->tx_bufs, num_threads - 1);
  vec_validate (pm->app_bufs, num_threads - 1);

  /* quic_quicly owns the CRYPTO_ENGINE_PICOTLS certkey slot. */
  pm->certkey_engine = app_crypto_engine_type_add ();
  tls_register_engine (&picotls_engine, CRYPTO_ENGINE_PICOTLS);

  clib_rwlock_init (&pm->ca_lock);
  pm->ca_store = X509_STORE_new ();
  if (!pm->ca_store)
    return clib_error_return (0, "failed to allocate picotls CA store");

  return 0;
}

VLIB_INIT_FUNCTION (tls_picotls_init) = {
  .runs_after = VLIB_INITS ("tls_init", "application_init"),
};

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Transport Layer Security (TLS) Engine, Picotls Based",
};
