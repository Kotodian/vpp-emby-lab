#ifndef __included_certs_h__
#define __included_certs_h__

#include <tlspicotls/tls_picotls.h>

int picotls_reinit_ca_chain (void);
int picotls_init_verifier (picotls_ctx_t *pc, picotls_config_t *cfg);

int picotls_init_certs (tls_ctx_t *ctx, picotls_config_t *cfg);
void picotls_dispose_config (picotls_config_t *cfg);
void picotls_server_release (picotls_server_t *server);

#endif /* __included_certs_h__ */
