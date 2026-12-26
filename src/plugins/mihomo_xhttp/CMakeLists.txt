# SPDX-License-Identifier: Apache-2.0

if(NOT OPENSSL_FOUND OR OPENSSL_VERSION VERSION_LESS "1.1.0")
  message(STATUS "OpenSSL unavailable, disabling mihomo_xhttp")
  return()
endif()

add_vpp_plugin(mihomo_xhttp
  SOURCES
  pool.c
  manager.c
  download.c
  upload.c
  timer.c
  LINK_LIBRARIES
  OpenSSL::Crypto
)

# Explicit test target only. Keep the client out of builds and packages.
add_library(mihomo_xhttp_unittest_plugin MODULE EXCLUDE_FROM_ALL test/client.c)
add_dependencies(mihomo_xhttp_unittest_plugin vpp_version_h api_headers)
target_compile_options(mihomo_xhttp_unittest_plugin PRIVATE
  ${VPP_DEFAULT_MARCH_FLAGS} -fvisibility=hidden)
set_target_properties(mihomo_xhttp_unittest_plugin PROPERTIES
  PREFIX ""
  LIBRARY_OUTPUT_DIRECTORY ${CMAKE_LIBRARY_OUTPUT_DIRECTORY}/vpp_plugins)
