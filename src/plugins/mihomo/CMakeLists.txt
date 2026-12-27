# SPDX-License-Identifier: Apache-2.0

vpp_find_path(MIHOMO_HS_INCLUDE NAMES hs/hs.h)
find_library(MIHOMO_HS_LIBRARY NAMES hs)
if(MIHOMO_HS_INCLUDE AND MIHOMO_HS_LIBRARY)
  include(CheckSymbolExists)
  set(CMAKE_REQUIRED_INCLUDES ${MIHOMO_HS_INCLUDE})
  set(CMAKE_REQUIRED_LIBRARIES ${MIHOMO_HS_LIBRARY})
  check_symbol_exists(hs_compile_lit_multi "hs/hs.h" MIHOMO_HS_LITERALS)
  if(MIHOMO_HS_LITERALS)
    include_directories(${MIHOMO_HS_INCLUDE})
    add_compile_definitions(MIHOMO_HAVE_HS)
    set(mihomo_libs ${MIHOMO_HS_LIBRARY})
  endif()
endif()

add_vpp_plugin(mihomo
  SOURCES
  mihomo.c
  mihomo_api.c
  probe.c
  cli.c
  policy/group.c
  policy/outbound.c
  policy/fib.c
  policy/domain.c
  policy/logic.c
  policy/ruleset.c
  dpo/group.c
  dpo/rule.c
  dpo/fakeip.c
  flow/binding.c
  flow/connections.c
  flow/fakeip.c

  LINK_LIBRARIES
  ${mihomo_libs}

  API_FILES
  mihomo.api
  mihomo_probe.api
)
