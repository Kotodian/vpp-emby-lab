#include <openssl/x509v3.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <vppinfra/error.h>
#include <vnet/session/application.h>
#include "certs.h"

static STACK_OF (X509_INFO) * picotls_read_pem (const u8 *data, size_t len)
{
  if (!len || len > INT_MAX)
    return NULL;
  BIO *bio = BIO_new_mem_buf (data, len);
  if (!bio)
    return NULL;
  STACK_OF (X509_INFO) *objects = PEM_X509_INFO_read_bio (bio, NULL, NULL, NULL);
  BIO_free (bio);
  return objects;
}

typedef struct picotls_identity_
{
  ptls_openssl_sign_certificate_t signer;
  ptls_iovec_t *certs;
  size_t count;
  u32 refs;
} picotls_identity_t;

static void
picotls_identity_release (picotls_identity_t *identity)
{
  if (clib_atomic_sub_fetch (&identity->refs, 1))
    return;
  ptls_openssl_dispose_sign_certificate (&identity->signer);
  for (size_t i = 0; i < identity->count; i++)
    free (identity->certs[i].base);
  free (identity->certs);
  clib_mem_free (identity);
}

static void
picotls_certkey_cleanup (app_certkey_int_ctx_t *cki)
{
  picotls_identity_release (cki->cert);
}

static picotls_identity_t *
picotls_load_identity (app_cert_key_pair_t *pair)
{
  ptls_context_t ptls = { 0 };
  picotls_identity_t *identity = NULL;
  STACK_OF (X509_INFO) *objects = picotls_read_pem (pair->cert, vec_len (pair->cert));
  STACK_OF (X509) *chain = sk_X509_new_null ();
  EVP_PKEY *key = NULL;

  if (!chain || sk_X509_INFO_num (objects) <= 0 || vec_len (pair->key) > INT_MAX)
    goto done;
  for (int i = 0; i < sk_X509_INFO_num (objects); i++)
    {
      X509 *cert = sk_X509_INFO_value (objects, i)->x509;
      if (!cert || !sk_X509_push (chain, cert))
	goto done;
    }

  BIO *bio = BIO_new_mem_buf (pair->key, vec_len (pair->key));
  if (!bio)
    goto done;
  key = PEM_read_bio_PrivateKey (bio, NULL, NULL, "");
  BIO_free (bio);
  if (!key || X509_check_private_key (sk_X509_value (chain, 0), key) != 1)
    goto done;

  identity = clib_mem_alloc (sizeof (*identity));
  if (ptls_openssl_init_sign_certificate (&identity->signer, key))
    goto fail;
  if (ptls_openssl_load_certificates (&ptls, NULL, chain))
    {
      ptls_openssl_dispose_sign_certificate (&identity->signer);
      goto fail;
    }
  identity->certs = ptls.certificates.list;
  identity->count = ptls.certificates.count;
  identity->refs = 1;
  goto done;

fail:
  clib_mem_free (identity);
  identity = NULL;
done:
  EVP_PKEY_free (key);
  sk_X509_free (chain);
  sk_X509_INFO_pop_free (objects, X509_INFO_free);
  if (!identity)
    ERR_clear_error ();
  return identity;
}

int
picotls_init_certs (tls_ctx_t *ctx, picotls_config_t *cfg)
{
  app_cert_key_pair_t *pair = app_cert_key_pair_get_if_valid (ctx->ckpair_index);
  crypto_engine_type_t engine = picotls_main.certkey_engine;
  clib_thread_index_t thread = ctx->c_thread_index;
  app_certkey_int_ctx_t *cki = NULL;
  picotls_identity_t *identity;

  if (!ctx->ckpair_index || !pair || !pair->cert || !pair->key)
    return -1;
  /* Pairs created before engine registration have no slot. */
  if (thread < vec_len (pair->cki) && engine < vec_len (pair->cki[thread]))
    cki = app_certkey_alloc_int_ctx (pair, thread, engine);
  identity = cki ? cki->cert : NULL;
  if (!identity)
    {
      identity = picotls_load_identity (pair);
      if (!identity)
	return -1;
      if (cki)
	{
	  cki->cert = identity;
	  cki->cleanup_cb = picotls_certkey_cleanup;
	}
    }
  /* The config may outlive removal of the application certificate. */
  if (cki)
    clib_atomic_add_fetch (&identity->refs, 1);
  cfg->identity = identity;
  cfg->ptls.sign_certificate = &identity->signer.super;
  cfg->ptls.certificates.list = identity->certs;
  cfg->ptls.certificates.count = identity->count;
  return 0;
}

void
picotls_dispose_config (picotls_config_t *cfg)
{
  if (cfg->identity)
    picotls_identity_release (cfg->identity);
}

void
picotls_server_release (picotls_server_t *server)
{
  if (clib_atomic_sub_fetch (&server->refs, 1))
    return;

  picotls_dispose_config (&server->cfg);
  vec_free (server->alpn_list);
  clib_mem_free (server);
}

static int
picotls_add_pem (X509_STORE *store, const u8 *data, size_t len, bool crl)
{
  STACK_OF (X509_INFO) *objects = picotls_read_pem (data, len);
  int ok = sk_X509_INFO_num (objects) > 0;
  for (int i = 0; ok && i < sk_X509_INFO_num (objects); i++)
    {
      X509_INFO *info = sk_X509_INFO_value (objects, i);
      if (crl)
	ok = info->crl && X509_STORE_add_crl (store, info->crl) == 1;
      else
	ok = info->x509 && X509_STORE_add_cert (store, info->x509) == 1;
    }
  sk_X509_INFO_pop_free (objects, X509_INFO_free);
  return ok ? 0 : -1;
}

int
picotls_reinit_ca_chain (void)
{
  picotls_main_t *pm = &picotls_main;
  tls_main_t *tm = vnet_tls_get_main ();
  X509_STORE *store = X509_STORE_new ();
  if (!store)
    return -1;

  if (X509_STORE_load_locations (store, tm->ca_cert_path, NULL) != 1 ||
      (tm->use_test_cert_in_ca &&
       picotls_add_pem (store, (const u8 *) test_srv_crt_rsa, test_srv_crt_rsa_len, false)))
    {
      X509_STORE_free (store);
      ERR_clear_error ();
      return -1;
    }

  clib_rwlock_writer_lock (&pm->ca_lock);
  X509_STORE *old = pm->ca_store;
  pm->ca_store = store;
  clib_rwlock_writer_unlock (&pm->ca_lock);
  X509_STORE_free (old);
  return 0;
}

static X509_STORE *
picotls_app_store (tls_ctx_t *ctx)
{
  if (!app_worker_get_if_valid (ctx->crypto_owner_app_wrk_index))
    return NULL;
  app_crypto_ca_trust_t *ca =
    app_crypto_get_wrk_ca_trust (ctx->crypto_owner_app_wrk_index, ctx->ca_trust_index);
  if (!ca)
    return NULL;

  /* The app's single internal store and update callback may be owned by
   * tlsopenssl. Retain one independent entry per worker and compare the
   * actual PEM data so CRL changes and reused app indices cannot go stale. */
  picotls_ca_cache_t *cache = &picotls_main.ca_cache[ctx->c_thread_index];
  if (cache->store && vec_is_equal (cache->ca_chain, ca->ca_chain) &&
      vec_is_equal (cache->crl, ca->crl))
    return cache->store;

  X509_STORE *store = X509_STORE_new ();
  if (!store || picotls_add_pem (store, ca->ca_chain, vec_len (ca->ca_chain), false) ||
      (vec_len (ca->crl) &&
       (picotls_add_pem (store, ca->crl, vec_len (ca->crl), true) ||
	!X509_STORE_set_flags (store, X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL))))
    {
      X509_STORE_free (store);
      ERR_clear_error ();
      return NULL;
    }
  X509_STORE_free (cache->store);
  vec_free (cache->ca_chain);
  vec_free (cache->crl);
  cache->ca_chain = vec_dup (ca->ca_chain);
  cache->crl = vec_dup (ca->crl);
  cache->store = store;
  return store;
}

static int
picotls_verify_identity (ptls_openssl_override_verify_certificate_t *self, ptls_t *tls, int ret,
			 int error, X509 *cert, STACK_OF (X509) * chain)
{
  picotls_ctx_t *pc = *ptls_get_data_ptr (tls);
  tls_ctx_t *ctx = &pc->ctx;
  const char *name = (const char *) ctx->srv_hostname;
  unsigned int flags = 0;

  /* Like tlsopenssl, a supplied hostname makes a chain error fatal even
   * with default or application verification. Always verify CertificateVerify. */
  if (ret && error != X509_V_OK && error != X509_V_ERR_OUT_OF_MEM && !name &&
      (!ctx->verify_cfg || (ctx->verify_cfg & TLS_VERIFY_F_PEER_CERT_APP_VERIFY)))
    ret = 0;
  if (ret)
    return ret;

  if (pc->client && (ctx->verify_cfg & TLS_VERIFY_F_HOSTNAME))
    {
      if (ctx->verify_cfg & TLS_VERIFY_F_HOSTNAME_STRICT)
	flags = X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS;
      int match = ptls_server_name_is_ipaddr (name) ? X509_check_ip_asc (cert, name, 0) :
						      X509_check_host (cert, name, 0, flags, NULL);
      if (match != 1)
	return PTLS_ALERT_BAD_CERTIFICATE;
    }

  /* picotls releases both arguments on return. The client attribute API
   * borrows the peer's chain with the leaf at index zero, as in tlsopenssl. */
  STACK_OF (X509) *peer = X509_chain_up_ref (chain);
  if (!peer || !X509_up_ref (cert))
    {
      sk_X509_pop_free (peer, X509_free);
      return PTLS_ERROR_NO_MEMORY;
    }
  if (pc->client && !sk_X509_unshift (peer, cert))
    {
      X509_free (cert);
      sk_X509_pop_free (peer, X509_free);
      return PTLS_ERROR_NO_MEMORY;
    }
  /* On the server the reported chain excludes the separately owned leaf. */
  pc->peer_cert = cert;
  pc->peer_chain = peer;
  return 0;
}

static ptls_openssl_override_verify_certificate_t picotls_identity = {
  .cb = picotls_verify_identity,
};

static int
picotls_verify_sign (void *data, uint16_t algo, ptls_iovec_t input, ptls_iovec_t signature)
{
  picotls_ctx_t *pc = data;
  int rv = pc->verify_sign (pc->verify_data, algo, input, signature);
  if (!rv && input.base)
    {
      X509 *leaf = pc->peer_cert;
      const ptls_openssl_signature_scheme_t *scheme =
	ptls_openssl_lookup_signature_schemes (X509_get0_pubkey (leaf));
      for (; scheme && scheme->scheme_id != UINT16_MAX; scheme++)
	if (scheme->scheme_id == algo)
	  {
	    pc->signature = scheme->scheme_md ? EVP_MD_name (scheme->scheme_md ()) : "ED25519";
	    break;
	  }
    }
  return rv;
}

static int
picotls_verify_certificate (ptls_verify_certificate_t *self, ptls_t *tls, const char *server_name,
			    int (**verify_sign) (void *, uint16_t, ptls_iovec_t, ptls_iovec_t),
			    void **verify_data, ptls_iovec_t *certs, size_t num_certs)
{
  picotls_ctx_t *pc = *ptls_get_data_ptr (tls);
  ptls_verify_certificate_t *verify = &pc->verifier.super;

  /* SSL_VERIFY_PEER requests a client certificate but permits an empty list. */
  if (!num_certs && pc->server && !(pc->ctx.verify_cfg & TLS_VERIFY_F_PEER_CERT))
    return 0;

  /* picotls would apply strict DNS matching to every SNI. Keep SNI independent
   * of identity checks and apply VPP's flags in the override callback. */
  int rv = verify->cb (verify, tls, NULL, &pc->verify_sign, &pc->verify_data, certs, num_certs);
  if (!rv)
    {
      *verify_sign = picotls_verify_sign;
      *verify_data = pc;
    }
  return rv;
}

int
picotls_init_verifier (picotls_ctx_t *pc, picotls_config_t *cfg)
{
  tls_ctx_t *ctx = &pc->ctx;
  picotls_main_t *pm = &picotls_main;
  X509_STORE *store;
  int rv;

  if (ctx->ca_trust_index)
    {
      store = picotls_app_store (ctx);
      if (!store)
	return -1;
      rv = ptls_openssl_init_verify_certificate (&pc->verifier, store);
    }
  else
    {
      /* The initializer takes a reference before a reload can retire the store. */
      clib_rwlock_reader_lock (&pm->ca_lock);
      rv = pm->ca_store ? ptls_openssl_init_verify_certificate (&pc->verifier, pm->ca_store) : -1;
      clib_rwlock_reader_unlock (&pm->ca_lock);
    }
  if (rv)
    return -1;
  pc->verifier.override_callback = &picotls_identity;
  if (!cfg)
    return 0;
  cfg->verify.algos = pc->verifier.super.algos;
  cfg->verify.cb = picotls_verify_certificate;
  cfg->ptls.verify_certificate = &cfg->verify;
  return 0;
}
