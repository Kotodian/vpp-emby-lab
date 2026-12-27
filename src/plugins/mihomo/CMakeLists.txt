# SPDX-License-Identifier: Apache-2.0

add_vpp_plugin(mihomo
  SOURCES
  mihomo.c
  mihomo_api.c
  cli.c
  policy/group.c
  policy/outbound.c
  policy/fib.c
  dpo/group.c
  dpo/rule.c
  dpo/fakeip.c
  flow/binding.c
  flow/fakeip.c

  API_FILES
  mihomo.api
)
