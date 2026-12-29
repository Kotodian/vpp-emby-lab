/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2025 Cisco Systems, Inc.
 */

#include <vnet/session/application_interface.h>
#include <vnet/session/application.h>
#include <vnet/session/session.h>
#include <vnet/tls/tls_inlines.h>
#include <vppinfra/unix.h>
#include <hs_apps/tls_test.h>

typedef struct
{
  u32 app_index;
  bool attached;
  u8 *uri;
  u32 tls_engine;
  u32 ckpair_index;
  u32 tls_profile_index;
  tls_verify_cfg_t verify_cfg;
  u8 cert_type; /* 0 = RSA (default), 1 = ECDSA */
  u8 *cert_file;
  u8 *key_file;
  u8 use_last_ckpair;
  tls_test_alpn_t alpn_protos;
  u64 rx_fifo_size;
  u8 echo;
  u8 shutdown;	       /* send a greeting and shut down on accept */
  u8 async_cert;       /* listen without a cert and provide it on request */
  u8 async_cert_hold;  /* hold cert requests until released */
} tls_server_cfg_t;

typedef struct
{
  u32 ckpair_index;
  u8 echo;
  u8 shutdown;
  u8 async_cert_hold;
} tls_server_listener_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline);
  u64 received_bytes;
  u32 accepted_count;
  u32 async_cert_reqs;
  f64 last_accept;
  u8 *server_name;
  tls_alpn_proto_t alpn;
  app_crypto_async_reply_t *held_reqs;
  app_crypto_async_reply_t *replies;
  u32 next_reply;
} tls_server_worker_t;

typedef struct
{
  u32 app_index;
  u32 ckpair_index;
  tls_server_listener_t *listeners;
  tls_server_worker_t *workers;
} tls_server_main_t;

tls_server_main_t tls_server_main;

static void
ts_disconnect (session_t *s)
{
  vnet_disconnect_args_t a = { .handle = session_handle (s),
			       .app_index = tls_server_main.app_index };

  vnet_disconnect_session (&a);
}

/* Close only the write side and keep receiving until the peer closes */
static void
ts_shutdown (session_t *s)
{
  static const char greeting[] = "hello from test tls server\n";
  vnet_shutdown_args_t a = { .handle = session_handle (s), .app_index = tls_server_main.app_index };

  svm_fifo_enqueue (s->tx_fifo, sizeof (greeting) - 1, (u8 *) greeting);
  if (svm_fifo_set_event (s->tx_fifo))
    session_program_tx_io_evt (s->handle, SESSION_IO_EVT_TX);
  vnet_shutdown_session (&a);
}

/* Drop whole datagrams and return the number of payload bytes dropped */
static u32
ts_drop_dgrams (svm_fifo_t *f)
{
  session_dgram_pre_hdr_t ph;
  u32 n_data = 0;

  while (svm_fifo_max_dequeue_cons (f) >= SESSION_CONN_HDR_LEN)
    {
      svm_fifo_peek (f, 0, sizeof (ph), (u8 *) &ph);
      svm_fifo_dequeue_drop (f, SESSION_CONN_HDR_LEN + ph.data_length);
      n_data += ph.data_length;
    }
  return n_data;
}

static int
ts_ts_rx_callback (session_t *ts)
{
  tls_server_main_t *sm = &tls_server_main;
  u32 n = svm_fifo_max_dequeue_cons (ts->rx_fifo);
  u32 n_deq = 0;

  if (sm->listeners[ts->opaque].echo && !(ts->flags & SESSION_F_UNIDIRECTIONAL))
    {
      u8 data[4096];
      int written;

      while ((n = clib_min (svm_fifo_max_dequeue_cons (ts->rx_fifo),
			    svm_fifo_max_enqueue_prod (ts->tx_fifo))))
	{
	  n = clib_min (n, sizeof (data));
	  svm_fifo_peek (ts->rx_fifo, 0, n, data);
	  written = svm_fifo_enqueue (ts->tx_fifo, n, data);
	  if (written <= 0)
	    break;
	  svm_fifo_dequeue_drop (ts->rx_fifo, written);
	  n_deq += written;
	  if (svm_fifo_set_event (ts->tx_fifo))
	    session_program_tx_io_evt (ts->handle, SESSION_IO_EVT_TX);
	}
      if (svm_fifo_max_dequeue_cons (ts->rx_fifo))
	svm_fifo_add_want_deq_ntf (ts->tx_fifo, SVM_FIFO_WANT_DEQ_NOTIF);
    }
  else if (session_get_transport_proto (ts) == TRANSPORT_PROTO_DTLS)
    n_deq = ts_drop_dgrams (ts->rx_fifo);
  else
    {
      svm_fifo_dequeue_drop (ts->rx_fifo, n);
      n_deq = n;
    }
  sm->workers[ts->thread_index].received_bytes += n_deq;
  if (svm_fifo_needs_deq_ntf (ts->rx_fifo, n_deq))
    {
      svm_fifo_clear_deq_ntf (ts->rx_fifo);
      session_program_transport_io_evt (ts->handle, SESSION_IO_EVT_RX);
    }

  /* Acknowledging the peer's close disables TX dequeue notifications.
   * Keep them enabled until all buffered input has been copied to TX. */
  if (ts->session_state >= SESSION_STATE_TRANSPORT_CLOSING && svm_fifo_is_empty_cons (ts->rx_fifo))
    ts_disconnect (ts);
  return 0;
}

static int
ts_ts_tx_callback (session_t *ts)
{
  if (tls_server_main.listeners[ts->opaque].echo)
    {
      svm_fifo_clear_deq_ntf (ts->tx_fifo);
      return ts_ts_rx_callback (ts);
    }
  clib_warning ("called...");
  return -1;
}

static int
ts_ts_accept_callback (session_t *ts)
{
  tls_server_main_t *sm = &tls_server_main;
  tls_server_worker_t *wrk = &sm->workers[ts->thread_index];
  session_t *listener = listen_session_get_from_handle (ts->listener_handle);
  transport_endpt_attr_t attr = { .type = TRANSPORT_ENDPT_ATTR_TLS_ALPN };

  /* QUIC streams inherit the index from the accepted parent session. */
  ts->opaque = listener->opaque;
  ts->session_state = SESSION_STATE_READY;
  wrk->alpn =
    session_transport_attribute (ts, 1 /* is_get */, &attr) ? TLS_ALPN_PROTO_NONE : attr.tls_alpn;
  attr.type = TRANSPORT_ENDPT_ATTR_TLS_SERVER_NAME;
  vec_free (wrk->server_name);
  if (!session_transport_attribute (ts, 1 /* is_get */, &attr))
    wrk->server_name = attr.tls_server_name;
  wrk->last_accept = vlib_time_now (vlib_get_main ());
  wrk->accepted_count++;

  if (sm->listeners[ts->opaque].shutdown && session_get_transport_proto (ts) == TRANSPORT_PROTO_TLS)
    ts_shutdown (ts);

  return 0;
}

static int
ts_ts_connected_callback (u32 app_index, u32 api_context, session_t *s, session_error_t err)
{
  clib_warning ("called...");
  return -1;
}

static void
ts_ts_disconnect_callback (session_t *s)
{
  ts_ts_rx_callback (s);
}

static void
ts_ts_reset_callback (session_t *s)
{
  ts_disconnect (s);
}

static void
ts_ts_cleanup_callback (session_t *s, session_cleanup_ntf_t ntf)
{
  /* Transport loss can interrupt an echo waiting for TX space. */
  if (ntf == SESSION_CLEANUP_TRANSPORT && !(s->flags & SESSION_F_APP_CLOSED))
    ts_disconnect (s);
}

static int
ts_add_segment_callback (u32 client_index, u64 segment_handle)
{
  return 0;
}

static int
ts_del_segment_callback (u32 client_index, u64 segment_handle)
{
  return 0;
}

/* A worker owns its replies until completion. A single interrupt can
 * cover an arbitrary batch without consuming one session MQ slot per RPC. */
VLIB_NODE_FN (tls_server_cert_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  tls_server_worker_t *wrk = &tls_server_main.workers[vm->thread_index];
  u32 end = clib_min (vec_len (wrk->replies), wrk->next_reply + VLIB_FRAME_SIZE);

  while (wrk->next_reply < end)
    {
      app_crypto_async_reply_t reply = wrk->replies[wrk->next_reply++];
      app_crypto_async_reply (&reply);
    }
  if (wrk->next_reply < vec_len (wrk->replies))
    vlib_node_set_interrupt_pending (vm, node->node_index);
  else
    {
      vec_reset_length (wrk->replies);
      wrk->next_reply = 0;
    }
  return 0;
}

VLIB_REGISTER_NODE (tls_server_cert_node) = {
  .name = "test-tls-server-cert",
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};

static int
ts_crypto_async_callback (app_crypto_async_req_t *req)
{
  tls_server_main_t *sm = &tls_server_main;
  tls_server_worker_t *wrk = &sm->workers[req->handle.thread_index];
  /* TLS requests the certificate before accept, when app_session_handle
   * still identifies the application listener. */
  tls_ctx_t *ctx = tls_ctx_get (req->handle.opaque);
  session_t *ls = listen_session_get_from_handle (ctx->app_session_handle);
  tls_server_listener_t *listener = &sm->listeners[ls->opaque];
  app_crypto_async_reply_t reply = {
    .app_index = sm->app_index,
    .req_index = req->req_index,
    .handle.thread_index = req->handle.thread_index,
    .req_type = APP_CRYPTO_ASYNC_REQ_TYPE_CERT,
    .async_cert.ckpair_index = listener->ckpair_index,
  };

  wrk->async_cert_reqs++;
  if (listener->async_cert_hold)
    vec_add1 (wrk->held_reqs, reply);
  else
    {
      vec_add1 (wrk->replies, reply);
      vlib_node_set_interrupt_pending (vlib_get_main (), tls_server_cert_node.index);
    }
  return 0;
}

static session_cb_vft_t ts_session_cb_vft = {
  .session_accept_callback = ts_ts_accept_callback,
  .session_disconnect_callback = ts_ts_disconnect_callback,
  .session_connected_callback = ts_ts_connected_callback,
  .add_segment_callback = ts_add_segment_callback,
  .del_segment_callback = ts_del_segment_callback,
  .builtin_app_rx_callback = ts_ts_rx_callback,
  .builtin_app_tx_callback = ts_ts_tx_callback,
  .session_reset_callback = ts_ts_reset_callback,
  .session_cleanup_callback = ts_ts_cleanup_callback,
  .app_crypto_async = ts_crypto_async_callback,
};

static int
ts_attach (tls_server_cfg_t *cfg)
{
  vnet_app_add_cert_key_pair_args_t _ck_pair, *ck_pair = &_ck_pair;
  clib_error_t *error;
  u8 *cert_data = 0, *key_data = 0;
  u64 options[APP_OPTIONS_N_OPTIONS];
  vnet_app_attach_args_t _a, *a = &_a;

  clib_memset (a, 0, sizeof (*a));
  clib_memset (options, 0, sizeof (options));

  a->api_client_index = ~0;
  a->name = format (0, "test_tls_server");
  a->session_cb_vft = &ts_session_cb_vft;
  a->options = options;
  a->options[APP_OPTIONS_SEGMENT_SIZE] = 128 << 20;
  a->options[APP_OPTIONS_ADD_SEGMENT_SIZE] = 128 << 20;
  a->options[APP_OPTIONS_RX_FIFO_SIZE] = cfg->rx_fifo_size;
  a->options[APP_OPTIONS_TX_FIFO_SIZE] = 8 << 10;
  a->options[APP_OPTIONS_FLAGS] = APP_OPTIONS_FLAGS_IS_BUILTIN;
  a->options[APP_OPTIONS_PREALLOC_FIFO_PAIRS] = 0;
  a->options[APP_OPTIONS_TLS_ENGINE] = CRYPTO_ENGINE_OPENSSL;

  if (vnet_application_attach (a))
    {
      /* App already attached (e.g. second listener on the same app) -
       * look it up by name and reuse it. Note: a->name is still a valid
       * VPP vector here because the attach function returns early without
       * touching it. */
      application_t *app = application_lookup_name (a->name);
      if (!app)
	{
	  vec_free (a->name);
	  return -1;
	}
      cfg->app_index = app->app_index;
      vec_free (a->name);
      goto add_ckpair;
    }

  vec_free (a->name);
  cfg->app_index = a->app_index;
  cfg->attached = true;

add_ckpair:
  if (cfg->use_last_ckpair && cfg->ckpair_index != SESSION_INVALID_INDEX)
    return 0;

  clib_memset (ck_pair, 0, sizeof (*ck_pair));
  if ((cfg->cert_file && !cfg->key_file) || (!cfg->cert_file && cfg->key_file))
    return -1;

  if (cfg->cert_file && cfg->key_file)
    {
      error = clib_file_contents ((char *) cfg->cert_file, &cert_data);
      if (error)
	{
	  clib_warning ("failed to read certificate file %s: %U", cfg->cert_file, format_clib_error,
			error);
	  clib_error_free (error);
	  return -1;
	}

      error = clib_file_contents ((char *) cfg->key_file, &key_data);
      if (error)
	{
	  clib_warning ("failed to read key file %s: %U", cfg->key_file, format_clib_error, error);
	  clib_error_free (error);
	  vec_free (cert_data);
	  return -1;
	}

      ck_pair->cert = cert_data;
      ck_pair->key = key_data;
      ck_pair->cert_len = vec_len (cert_data);
      ck_pair->key_len = vec_len (key_data);
    }
  else if (cfg->cert_type == 1)
    {
      ck_pair->cert = (u8 *) test_srv_crt_ecdsa;
      ck_pair->key = (u8 *) test_srv_key_ecdsa;
      ck_pair->cert_len = test_srv_crt_ecdsa_len;
      ck_pair->key_len = test_srv_key_ecdsa_len;
    }
  else
    {
      ck_pair->cert = (u8 *) test_srv_crt_rsa;
      ck_pair->key = (u8 *) test_srv_key_rsa;
      ck_pair->cert_len = test_srv_crt_rsa_len;
      ck_pair->key_len = test_srv_key_rsa_len;
    }

  if (!ck_pair->cert_len || !ck_pair->key_len || vnet_app_add_cert_key_pair (ck_pair))
    {
      vec_free (cert_data);
      vec_free (key_data);
      return -1;
    }
  cfg->ckpair_index = ck_pair->index;
  vec_free (cert_data);
  vec_free (key_data);

  return 0;
}

static int
ts_listen (tls_server_cfg_t *cfg)
{
  vnet_listen_args_t _a, *a = &_a;
  transport_endpt_ext_cfg_t *ext_cfg;
  char *uri;
  int rv;

  clib_memset (a, 0, sizeof (*a));
  a->app_index = cfg->app_index;

  ASSERT (cfg->uri);
  vec_terminate_c_string (cfg->uri);
  uri = (char *) cfg->uri;

  if (parse_uri (uri, &a->sep_ext))
    return -1;

  ext_cfg =
    session_endpoint_add_ext_cfg (&a->sep_ext, TRANSPORT_ENDPT_EXT_CFG_CRYPTO,
				  sizeof (transport_endpt_crypto_cfg_t));
  /* Without a cert, the tls engine requests one when a client connects */
  ext_cfg->crypto.ckpair_index = cfg->async_cert ? 0 : cfg->ckpair_index;
  ext_cfg->crypto.verify_cfg = cfg->verify_cfg;
  ext_cfg->crypto.crypto_engine = cfg->tls_engine;
  ext_cfg->crypto.tls_profile_index = cfg->tls_profile_index;
  clib_memcpy (ext_cfg->crypto.alpn_protos, cfg->alpn_protos, sizeof (ext_cfg->crypto.alpn_protos));

  a->sep_ext.opaque = vec_len (tls_server_main.listeners);
  rv = vnet_listen (a);

  session_endpoint_free_ext_cfgs (&a->sep_ext);

  return rv;
}

static clib_error_t *
tls_server_create_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  u32 slot, proto;
  tls_server_main_t *sm = &tls_server_main;
  unformat_input_t _line_input, *line_input = &_line_input;
  clib_error_t *error = 0;

  tls_server_cfg_t config = {
    .ckpair_index = tls_server_main.ckpair_index,
    .tls_engine = CRYPTO_ENGINE_NONE,
    .tls_profile_index = ~0,
    .rx_fifo_size = 8 << 10,
  };
  tls_server_cfg_t *cfg = &config;

  if (!unformat_user (input, unformat_line_input, line_input))
    return clib_error_return (0, "expected URI");

  while (unformat_check_input (line_input) != UNFORMAT_END_OF_INPUT)
    {
      if (!cfg->uri && unformat (line_input, "uri %_%v%_", &cfg->uri))
	;
      else if (unformat (line_input, "tls-engine %u", &cfg->tls_engine))
	{
	  if (cfg->tls_engine > CLIB_U8_MAX)
	    {
	      error = clib_error_return (0, "invalid TLS engine");
	      goto done;
	    }
	}
      else if (unformat (line_input, "rx-fifo-size %U", unformat_memory_size, &cfg->rx_fifo_size))
	;
      else if (unformat (line_input, "echo"))
	cfg->echo = 1;
      else if (unformat (line_input, "shutdown"))
	cfg->shutdown = 1;
      else if (unformat (line_input, "alpn-proto%u %u", &slot, &proto))
	{
	  if (!tls_test_set_alpn (cfg->alpn_protos, slot, proto))
	    {
	      error = clib_error_return (0, "invalid ALPN slot or protocol");
	      goto done;
	    }
	}
      else if (unformat (line_input, "verify peer-cert"))
	cfg->verify_cfg |= TLS_VERIFY_F_PEER_CERT;
      else if (unformat (line_input, "verify peer"))
	cfg->verify_cfg |= TLS_VERIFY_F_PEER;
      else if (unformat (line_input, "profile-index %d", &cfg->tls_profile_index))
	;
      else if (unformat (line_input, "cert-type ecdsa"))
	cfg->cert_type = 1;
      else if (unformat (line_input, "cert-type rsa"))
	cfg->cert_type = 0;
      else if (!cfg->cert_file && unformat (line_input, "cert %s", &cfg->cert_file))
	;
      else if (!cfg->key_file && unformat (line_input, "key %s", &cfg->key_file))
	;
      else if (unformat (line_input, "use-last-ckpair"))
	cfg->use_last_ckpair = 1;
      else if (unformat (line_input, "async-cert-hold"))
	cfg->async_cert = cfg->async_cert_hold = 1;
      else if (unformat (line_input, "async-cert"))
	cfg->async_cert = 1;
      else
	{
	  error = clib_error_return (0, "failed: unknown input `%U'",
				     format_unformat_error, line_input);
	  goto done;
	}
    }

  if (!cfg->uri)
    {
      error = clib_error_return (0, "expected URI");
      goto done;
    }
  if (!tls_test_alpn_is_contiguous (cfg->alpn_protos))
    {
      error = clib_error_return (0, "invalid ALPN slot sequence");
      goto done;
    }

  /* Shut down sessions can't write after the greeting */
  if (cfg->shutdown)
    cfg->echo = 0;

  session_enable_disable_args_t args = { .is_en = 1,
					 .rt_engine_type =
					   RT_BACKEND_ENGINE_RULE_TABLE };
  error = vnet_session_enable_disable (vm, &args);
  if (error)
    goto done;

  if (ts_attach (cfg))
    {
      error = clib_error_return (0, "attach failed");
      goto done;
    }
  if (ts_listen (cfg))
    {
      error = clib_error_return (0, "listen failed");
      goto done;
    }

  sm->app_index = cfg->app_index;
  sm->ckpair_index = cfg->ckpair_index;
  tls_server_listener_t listener = {
    .ckpair_index = cfg->ckpair_index,
    .echo = cfg->echo,
    .shutdown = cfg->shutdown,
    .async_cert_hold = cfg->async_cert_hold,
  };
  vec_add1 (sm->listeners, listener);
  vlib_cli_output (vm, "server started");

done:
  if (error && cfg->ckpair_index != sm->ckpair_index)
    vnet_app_del_cert_key_pair (cfg->ckpair_index);
  if (error && cfg->attached)
    {
      vnet_app_detach_args_t da = { .app_index = cfg->app_index, .api_client_index = ~0 };
      vnet_application_detach (&da);
    }
  vec_free (cfg->uri);
  vec_free (cfg->cert_file);
  vec_free (cfg->key_file);
  unformat_free (line_input);

  return error;
}

VLIB_CLI_COMMAND (tls_server_create_command, static) = {
  .path = "test tls server",
  .short_help = "test tls server uri <tls://ip/port> [tls-engine %d] "
		"[rx-fifo-size <bytes>[k|m]] [echo] [shutdown] "
		"[alpn-proto1 <id>] [alpn-proto2 <id>] [alpn-proto3 <id>] [alpn-proto4 <id>] "
		"[verify <peer|peer-cert>] [use-last-ckpair] "
		"[profile-index %d] [cert <cert-file> key <key-file>] [async-cert|async-cert-hold]",
  .function = tls_server_create_command_fn,
};

/* Reply to the cert requests held so far */
static clib_error_t *
tls_server_release_certs_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  tls_server_main_t *sm = &tls_server_main;
  tls_server_worker_t *wrk;
  u32 count = 0;

  /* The CLI barrier protects both vectors until the owner resumes. */
  vec_foreach (wrk, sm->workers)
    {
      if (!vec_len (wrk->held_reqs))
	continue;
      count += vec_len (wrk->held_reqs);
      vec_append (wrk->replies, wrk->held_reqs);
      vec_reset_length (wrk->held_reqs);
      vlib_node_set_interrupt_pending (vlib_get_main_by_index (wrk - sm->workers),
				       tls_server_cert_node.index);
    }
  vlib_cli_output (vm, "released %u cert requests", count);
  return 0;
}

VLIB_CLI_COMMAND (tls_server_release_certs_command, static) = {
  .path = "test tls server release-certs",
  .short_help = "test tls server release-certs",
  .function = tls_server_release_certs_fn,
};

static clib_error_t *
show_tls_server_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  tls_server_main_t *sm = &tls_server_main;

  if (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "unknown input `%U'", format_unformat_error,
			      input);

  u32 requests = 0, accepted = 0;
  u64 received = 0;
  tls_server_worker_t *wrk, *latest = NULL;
  vec_foreach (wrk, sm->workers)
    {
      received += wrk->received_bytes;
      accepted += wrk->accepted_count;
      requests += wrk->async_cert_reqs;
      if (wrk->accepted_count && (!latest || wrk->last_accept > latest->last_accept))
	latest = wrk;
    }
  vlib_cli_output (vm, "accepted connections %u", accepted);
  vlib_cli_output (vm, "received bytes %llu", received);
  vlib_cli_output (vm, "async cert requests %u", requests);
  if (latest)
    {
      vlib_cli_output (vm, "ALPN selected: %U", format_tls_alpn_proto, latest->alpn);
      if (latest->server_name)
	vlib_cli_output (vm, "server name %v", latest->server_name);
    }
  return 0;
}

VLIB_CLI_COMMAND (show_tls_server, static) = {
  .path = "show test tls server",
  .short_help = "show test tls server",
  .function = show_tls_server_fn,
};

clib_error_t *
tls_server_main_init (vlib_main_t *vm)
{
  tls_server_main_t *sm = &tls_server_main;
  vec_validate_aligned (sm->workers, vlib_num_workers (), CLIB_CACHE_LINE_BYTES);
  sm->ckpair_index = SESSION_INVALID_INDEX;
  return 0;
}

VLIB_INIT_FUNCTION (tls_server_main_init);
