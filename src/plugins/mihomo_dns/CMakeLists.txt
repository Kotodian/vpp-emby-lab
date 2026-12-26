# SPDX-License-Identifier: Apache-2.0
add_vpp_plugin(mihomo_dns
  SOURCES
  resolver.c
  upstream.c

  API_FILES
  mihomo_dns.api
)
