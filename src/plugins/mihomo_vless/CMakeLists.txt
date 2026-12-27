# SPDX-License-Identifier: Apache-2.0

if(NOT OPENSSL_FOUND OR OPENSSL_VERSION VERSION_LESS "1.1.0")
  message(STATUS "OpenSSL unavailable, disabling mihomo_vless")
  return()
endif()

add_vpp_plugin(mihomo_vless
  SOURCES
  client.c
  encryption.c
  xhttp/pool.c
  xhttp/manager.c
  xhttp/download.c
  xhttp/upload.c
  xhttp/timer.c

  LINK_LIBRARIES OpenSSL::Crypto
  API_FILES
  mihomo_vless.api
)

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
  target_compile_definitions(mihomo_vless_plugin PRIVATE VLESS_ENCRYPTION=1)
  target_include_directories(mihomo_vless_plugin PRIVATE
    ${VLESS_OQS_INCLUDE} ${VLESS_BLAKE3_INCLUDE})
  target_link_libraries(mihomo_vless_plugin ${VLESS_OQS} ${VLESS_BLAKE3})
else()
  message(STATUS "mihomo_vless encryption disabled: requires OpenSSL >= 1.1.1, liboqs with ML-KEM-768 and libblake3")
endif()

add_vpp_test(test_mihomo_vless
  NO_INSTALL
  SOURCES test/packet.c encryption.c
  DEPENDS api_headers
  LINK_LIBRARIES vppinfra
)

# Explicit test target only. Keep the client out of builds and packages.
add_library(mihomo_xhttp_unittest_plugin MODULE EXCLUDE_FROM_ALL xhttp/test/client.c)
# VPP plugins have NO_SONAME. Link by filename so the loader resolves
# the sibling via $ORIGIN even when the test runs outside the build tree.
add_dependencies(mihomo_xhttp_unittest_plugin mihomo_vless_plugin)
target_link_directories(mihomo_xhttp_unittest_plugin PRIVATE $<TARGET_FILE_DIR:mihomo_vless_plugin>)
target_link_libraries(mihomo_xhttp_unittest_plugin PRIVATE -l:$<TARGET_FILE_NAME:mihomo_vless_plugin>)
target_compile_options(mihomo_xhttp_unittest_plugin PRIVATE
  ${VPP_DEFAULT_MARCH_FLAGS} -fvisibility=hidden)
set_target_properties(mihomo_xhttp_unittest_plugin PROPERTIES
  PREFIX ""
  LIBRARY_OUTPUT_DIRECTORY ${CMAKE_LIBRARY_OUTPUT_DIRECTORY}/vpp_plugins)
