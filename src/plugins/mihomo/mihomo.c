/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo/mihomo.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>

mihomo_main_t mihomo_main;

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Mihomo policy groups",
};
