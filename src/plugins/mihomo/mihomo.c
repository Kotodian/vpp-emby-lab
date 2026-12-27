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
  mihomo_main.sniff_enabled =
    vlib_get_plugin_symbol ("mihomo_session_plugin.so", "mihomo_sniff_enabled");
  mihomo_main.session_get_dpo =
    vlib_get_plugin_symbol ("mihomo_session_plugin.so", "mihomo_session_get_dpo_by_name");
  mihomo_main.session_mapped_udp =
    vlib_get_plugin_symbol ("mihomo_session_plugin.so", "mihomo_session_mapped_udp");
  mihomo_main.session_decided =
    vlib_get_plugin_symbol ("mihomo_session_plugin.so", "mihomo_session_decided");
  mihomo_main.fakeip_reserved =
    vlib_get_plugin_symbol ("mihomo_dns_plugin.so", "mihomo_fakeip_reserved");
  mihomo_main.fakeip_hold = vlib_get_plugin_symbol ("mihomo_dns_plugin.so", "mihomo_fakeip_hold");
  mihomo_main.fakeip_release =
    vlib_get_plugin_symbol ("mihomo_dns_plugin.so", "mihomo_fakeip_release");
  mihomo_main.fakeip_held_name =
    vlib_get_plugin_symbol ("mihomo_dns_plugin.so", "mihomo_fakeip_held_name");
  mihomo_main.dns_resolve_slot =
    vlib_get_plugin_symbol ("mihomo_dns_plugin.so", "mihomo_dns_resolve_slot");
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
  .description = "Mihomo policy groups",
};
