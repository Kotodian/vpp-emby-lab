# SPDX-License-Identifier: Apache-2.0

find_path(SS_BLAKE3_INCLUDE blake3.h)
find_library(SS_BLAKE3 blake3)
find_path(SS_SODIUM_INCLUDE sodium.h)
find_library(SS_SODIUM sodium)
if(SS_BLAKE3_INCLUDE AND SS_BLAKE3 AND SS_SODIUM_INCLUDE AND SS_SODIUM)
  list(APPEND sources ss/client.c ss/crypto.c ss/tcp.c ss/udp.c)
  list(APPEND apis ss/mihomo_ss.api)
  list(APPEND libs ${SS_BLAKE3} ${SS_SODIUM})
  include_directories(${SS_BLAKE3_INCLUDE} ${SS_SODIUM_INCLUDE})
else()
  message(STATUS "Shadowsocks disabled: requires libblake3 and libsodium")
endif()

find_library(SNELL_ARGON2 NAMES argon2 libargon2.so.1)
find_library(SNELL_GCRYPT NAMES gcrypt libgcrypt.so.20)
if(SNELL_ARGON2 AND SNELL_GCRYPT)
  list(APPEND sources snell/client.c snell/frame.c snell/profile.c snell/kdf.c)
  list(APPEND apis snell/mihomo_snell.api)
  list(APPEND libs ${SNELL_ARGON2} ${SNELL_GCRYPT})
  add_vpp_test(test_mihomo_snell
    NO_INSTALL
    SOURCES snell/test/profile.c snell/profile.c
    DEPENDS api_headers
    LINK_LIBRARIES vppinfra ${SNELL_GCRYPT}
  )
else()
  message(STATUS "Snell disabled: requires libargon2 and libgcrypt")
endif()

if(OPENSSL_FOUND AND OPENSSL_VERSION VERSION_GREATER_EQUAL "1.1.0")
  list(APPEND sources vless/client.c vless/encryption.c
    vless/xhttp/pool.c vless/xhttp/manager.c vless/xhttp/download.c
    vless/xhttp/upload.c vless/xhttp/timer.c)
  list(APPEND apis vless/mihomo_vless.api)
  list(APPEND libs OpenSSL::Crypto)
else()
  message(STATUS "VLESS disabled: requires OpenSSL >= 1.1.0")
endif()

if(NOT sources)
  return()
endif()
add_vpp_plugin(mihomo_outbound
  SOURCES outbound.c ${sources}
  API_FILES ${apis}
  LINK_LIBRARIES ${libs}
)

if(NOT "vless/mihomo_vless.api" IN_LIST apis)
  return()
endif()

find_path(VLESS_OQS_INCLUDE oqs/kem_ml_kem.h)
find_library(VLESS_OQS oqs)
find_path(VLESS_BLAKE3_INCLUDE blake3.h)
find_library(VLESS_BLAKE3 blake3)
if(VLESS_OQS_INCLUDE AND VLESS_OQS AND OPENSSL_VERSION VERSION_GREATER_EQUAL "1.1.1")
  include(CheckSymbolExists)
  set(CMAKE_REQUIRED_INCLUDES ${VLESS_OQS_INCLUDE})
  set(CMAKE_REQUIRED_LIBRARIES ${VLESS_OQS} OpenSSL::Crypto)
  check_symbol_exists(OQS_KEM_ml_kem_768_encaps "oqs/oqs.h" VLESS_MLKEM768)
endif()
if(VLESS_MLKEM768 AND VLESS_OQS_INCLUDE AND VLESS_OQS AND
   VLESS_BLAKE3_INCLUDE AND VLESS_BLAKE3 AND OPENSSL_VERSION VERSION_GREATER_EQUAL "1.1.1")
  target_compile_definitions(mihomo_outbound_plugin PRIVATE VLESS_ENCRYPTION=1)
  target_include_directories(mihomo_outbound_plugin PRIVATE
    ${VLESS_OQS_INCLUDE} ${VLESS_BLAKE3_INCLUDE})
  target_link_libraries(mihomo_outbound_plugin ${VLESS_OQS} ${VLESS_BLAKE3})
else()
  message(STATUS "mihomo_vless encryption disabled: requires OpenSSL >= 1.1.1, liboqs with ML-KEM-768 and libblake3")
endif()

add_vpp_test(test_mihomo_vless
  NO_INSTALL
  SOURCES vless/test/packet.c vless/encryption.c
  DEPENDS api_headers
  LINK_LIBRARIES vppinfra
)

# Explicit test target only. Keep the client out of builds and packages.
add_library(mihomo_xhttp_unittest_plugin MODULE EXCLUDE_FROM_ALL vless/xhttp/test/client.c)
# VPP plugins have NO_SONAME. Link by filename so the loader resolves
# the sibling via $ORIGIN even when the test runs outside the build tree.
add_dependencies(mihomo_xhttp_unittest_plugin mihomo_outbound_plugin)
target_link_directories(mihomo_xhttp_unittest_plugin PRIVATE $<TARGET_FILE_DIR:mihomo_outbound_plugin>)
target_link_libraries(mihomo_xhttp_unittest_plugin PRIVATE -l:$<TARGET_FILE_NAME:mihomo_outbound_plugin>)
target_compile_options(mihomo_xhttp_unittest_plugin PRIVATE
  ${VPP_DEFAULT_MARCH_FLAGS} -fvisibility=hidden)
set_target_properties(mihomo_xhttp_unittest_plugin PROPERTIES
  PREFIX ""
  LIBRARY_OUTPUT_DIRECTORY ${CMAKE_LIBRARY_OUTPUT_DIRECTORY}/vpp_plugins)
