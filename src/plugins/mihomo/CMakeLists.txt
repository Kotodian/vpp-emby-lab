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
  flow/binding.c

  API_FILES
  mihomo.api
)
