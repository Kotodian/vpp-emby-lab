# SPDX-License-Identifier: Apache-2.0
add_vpp_plugin(mihomo_dns
  SOURCES
  resolver.c
  upstream.c
  runtime.c

  INSTALL_HEADERS
  mihomo_dns.h

  API_FILES
  mihomo_dns.api
)
