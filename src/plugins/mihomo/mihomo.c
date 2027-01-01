/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo/mihomo.h>
#include <vlib/unix/plugin.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>

mihomo_main_t mihomo_main = {
  .sniff_dpo = DPO_INVALID,
  .traffic = { .stat_segment_name = "/mihomo/flows/traffic" },
};

static clib_error_t *
mihomo_init (vlib_main_t *vm)
{
  mihomo_main.dns = vlib_get_plugin_symbol ("mihomo_dns_plugin.so", "mihomo_dns_vft");
  mihomo_main.source = fib_source_allocate ("mihomo", FIB_SOURCE_PRIORITY_HI, FIB_SOURCE_BH_SIMPLE);
  mihomo_group_dpo_init ();
  mihomo_rule_dpo_init ();
  return 0;
}

VLIB_INIT_FUNCTION (mihomo_init) = {
  .runs_after = VLIB_INITS ("fib_module_init"),
};

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Mihomo policy groups and transparent proxy",
};
