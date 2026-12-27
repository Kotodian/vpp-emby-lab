# SPDX-License-Identifier: Apache-2.0

add_vpp_plugin(mihomo_session
  SOURCES
  session.c
  pair.c
  dialer.c
  sniff/sniff.c
  sniff/parse.c

  API_FILES
  mihomo_dialer.api
  sniff/mihomo_sniff.api
)

# Explicit test target only. Keep the mock out of builds and packages.
add_library(mihomo_session_unittest_plugin MODULE EXCLUDE_FROM_ALL test/outbound.c)
add_dependencies(mihomo_session_unittest_plugin vpp_version_h api_headers)
target_compile_options(mihomo_session_unittest_plugin PRIVATE
  ${VPP_DEFAULT_MARCH_FLAGS} -fvisibility=hidden)
set_target_properties(mihomo_session_unittest_plugin PROPERTIES
  PREFIX ""
  LIBRARY_OUTPUT_DIRECTORY ${CMAKE_LIBRARY_OUTPUT_DIRECTORY}/vpp_plugins)
