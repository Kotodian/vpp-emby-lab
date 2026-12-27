# SPDX-License-Identifier: Apache-2.0
find_path(SS_BLAKE3_INCLUDE blake3.h)
find_library(SS_BLAKE3 blake3)
find_path(SS_SODIUM_INCLUDE sodium.h)
find_library(SS_SODIUM sodium)
if(NOT SS_BLAKE3_INCLUDE OR NOT SS_BLAKE3 OR NOT SS_SODIUM_INCLUDE OR NOT SS_SODIUM)
  message(WARNING "mihomo_ss requires libblake3 and libsodium")
  return()
endif()

include_directories(${SS_BLAKE3_INCLUDE} ${SS_SODIUM_INCLUDE})
add_vpp_plugin(mihomo_ss
  SOURCES
  client.c
  crypto.c
  tcp.c
  udp.c
  API_FILES
  mihomo_ss.api
  LINK_LIBRARIES ${SS_BLAKE3} ${SS_SODIUM}
)
