# SPDX-License-Identifier: Apache-2.0
add_vpp_plugin(mihomo_dns
  SOURCES
  api.c
  resolver.c
  upstream.c
  session.c
  stream.c
  doh.c
  runtime.c

  INSTALL_HEADERS
  mihomo_dns.h
  resolve.h

  API_FILES
  mihomo_dns.api
)
