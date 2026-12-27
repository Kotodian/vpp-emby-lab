# SPDX-License-Identifier: Apache-2.0
add_vpp_plugin(mihomo_dns
  SOURCES
  api.c
  policy.c
  intercept.c
  fakeip/fakeip.c
  resolver.c
  upstream.c
  session.c
  stream.c
  doh.c
  runtime.c

  INSTALL_HEADERS
  mihomo_dns.h
  resolve.h
  fakeip/fakeip.h

  API_FILES
  mihomo_dns.api
  fakeip/mihomo_fakeip.api
)

# Explicitly built by the PG tests only. Keep the probe out of the plugin path.
if(TARGET mihomo_dns_plugin)
  add_library(mihomo_dns_test_plugin MODULE EXCLUDE_FROM_ALL test_client.c)
  add_dependencies(mihomo_dns_test_plugin mihomo_dns_plugin)
  target_compile_options(mihomo_dns_test_plugin PRIVATE ${VPP_DEFAULT_MARCH_FLAGS} -fvisibility=hidden)
  set_target_properties(mihomo_dns_test_plugin PROPERTIES
    PREFIX "" LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/dns-test-plugins")
endif()
