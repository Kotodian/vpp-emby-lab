/* SPDX-License-Identifier: Apache-2.0 */

#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>

#include <mihomo_outbound/outbound.h>

mihomo_outbound_main_t mihomo_outbound_main;

static clib_error_t *
outbound_init (vlib_main_t *vm)
{
  mihomo_outbound_main_t *om = &mihomo_outbound_main;
  om->set_stream = vlib_get_plugin_symbol ("mihomo_plugin.so", "mihomo_session_set_stream");
  om->target_domain = vlib_get_plugin_symbol ("mihomo_plugin.so", "mihomo_session_target_domain");
  om->final_domain = vlib_get_plugin_symbol ("mihomo_plugin.so", "mihomo_session_final_domain");
  om->wake_pair = vlib_get_plugin_symbol ("mihomo_plugin.so", "mihomo_session_wake_pair");
  om->ip4_lookup = vlib_get_node_by_name (vm, (u8 *) "ip4-lookup")->index;
  return 0;
}

VLIB_INIT_FUNCTION (outbound_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Mihomo outbound protocols",
};
