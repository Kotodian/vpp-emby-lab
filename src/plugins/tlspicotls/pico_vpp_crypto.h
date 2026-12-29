/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2020 Intel and/or its affiliates.
 */

#ifndef __included_pico_vpp_crypto_h__
#define __included_pico_vpp_crypto_h__

#include <stdbool.h>
#include <picotls.h>

extern ptls_cipher_suite_t *ptls_vpp_crypto_cipher_suites[3];
extern __thread bool picotls_crypto_failed;

static inline bool
picotls_crypto_error (void)
{
  bool failed = picotls_crypto_failed;
  picotls_crypto_failed = false;
  return failed;
}

#endif /* __included_pico_vpp_crypto_h__ */
