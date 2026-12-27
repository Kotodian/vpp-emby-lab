# SPDX-License-Identifier: Apache-2.0

find_library(SNELL_ARGON2 NAMES argon2 libargon2.so.1)
find_library(SNELL_GCRYPT NAMES gcrypt libgcrypt.so.20)
if(NOT SNELL_ARGON2 OR NOT SNELL_GCRYPT)
  message(WARNING "mihomo_snell requires libargon2 and libgcrypt")
  return()
endif()

add_vpp_plugin(mihomo_snell
  SOURCES
  client.c
  frame.c
  profile.c
  kdf.c
  API_FILES
  mihomo_snell.api
  LINK_LIBRARIES ${SNELL_ARGON2} ${SNELL_GCRYPT}
)

add_vpp_test(test_mihomo_snell
  NO_INSTALL
  SOURCES test/profile.c profile.c
  DEPENDS api_headers
  LINK_LIBRARIES vppinfra ${SNELL_GCRYPT}
)
