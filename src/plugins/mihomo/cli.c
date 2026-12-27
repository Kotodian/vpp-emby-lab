/* SPDX-License-Identifier: Apache-2.0 */

#include <mihomo/mihomo.h>

static clib_error_t *
show_mihomo_groups (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  mihomo_main_t *mm = &mihomo_main;
  mihomo_group_t *group;

  vlib_cli_output (vm, "Mihomo groups: %u", pool_elts (mm->groups));
  pool_foreach (group, mm->groups)
    vlib_cli_output (vm, "%u %v", (u32) (group - mm->groups), group->name);
  return 0;
}

VLIB_CLI_COMMAND (show_mihomo_groups_command, static) = {
  .path = "show mihomo groups",
  .short_help = "show mihomo groups",
  .function = show_mihomo_groups,
};

static clib_error_t *
show_mihomo_flows (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  mihomo_outbound_t *ob;
  pool_foreach (ob, mihomo_main.outbounds)
    vlib_cli_output (vm, "outbound %s refs %llu", ob->name,
		     vlib_get_simple_counter (&mihomo_main.flow_refs, ob - mihomo_main.outbounds));
  return 0;
}

VLIB_CLI_COMMAND (show_mihomo_flows_command, static) = {
  .path = "show mihomo flows",
  .short_help = "show mihomo flows",
  .function = show_mihomo_flows,
};
