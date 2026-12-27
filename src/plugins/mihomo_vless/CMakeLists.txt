# SPDX-License-Identifier: Apache-2.0

add_vpp_plugin(mihomo_vless
  SOURCES
  client.c
  API_FILES
  mihomo_vless.api
)

add_vpp_test(test_mihomo_vless
  NO_INSTALL
  SOURCES test/packet.c
  DEPENDS api_headers
  LINK_LIBRARIES vppinfra
)
