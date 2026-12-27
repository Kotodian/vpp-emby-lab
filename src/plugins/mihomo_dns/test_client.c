/* SPDX-License-Identifier: Apache-2.0 */
#include <mihomo_dns/resolve.h>
#include <mihomo_dns/fakeip/fakeip.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>

/* One outstanding test operation. The CLI runs under the worker barrier
   and returns before the selected thread processes its interrupt. */
static struct
{
  typeof (mihomo_dns_resolve) *resolve;
  typeof (mihomo_dns_resolve_in) *resolve_in;
  typeof (mihomo_fakeip_held_name) *held_name;
  typeof (mihomo_fakeip_release) *release;
  typeof (mihomo_fakeip_lookup) *lookup;
  typeof (mihomo_fakeip_hold) *hold;
  u8 *name;
  u32 group, poll;
  bool pending;
  int rv;
  mihomo_dns_result_t result;
} probe;

VLIB_NODE_FN (dns_probe_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  if (probe.group == ~0u)
    probe.rv = probe.resolve (vm, (char *) probe.name, probe.poll, &probe.result);
  else
    probe.rv = probe.resolve_in (vm, probe.group, (char *) probe.name, probe.poll, &probe.result);
  probe.pending = false;
  return 0;
}

VLIB_REGISTER_NODE (dns_probe_node) = {
  .name = "mihomo-dns-probe",
  .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};

static clib_error_t *
probe_command (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  u32 thread;
  if (unformat (input, "result"))
    {
      if (probe.pending)
	vlib_cli_output (vm, "pending");
      else if (probe.name)
	{
	  vlib_cli_output (vm, "%d %u %U %llu", probe.rv, probe.result.state, format_ip4_address,
			   &probe.result.address, probe.result.remaining_ms);
	  vec_free (probe.name);
	}
      else
	return clib_error_return (0, "no operation");
      return 0;
    }
  if (probe.name)
    return clib_error_return (0, "previous result outstanding");
  if (!unformat (input, "%u %u %u %s", &thread, &probe.group, &probe.poll, &probe.name) ||
      thread > vlib_num_workers ())
    {
      vec_free (probe.name);
      return clib_error_return (0, "expected thread group lookup-only name");
    }
  probe.pending = true;
  vlib_node_set_interrupt_pending (vlib_get_main_by_index (thread), dns_probe_node.index);
  return 0;
}

VLIB_CLI_COMMAND (dns_probe_command, static) = {
  .path = "test mihomo dns",
  .function = probe_command,
};

/* A test-only reference survives a scheduler turn and configuration calls. */
static clib_error_t *
mapping_command (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  static u64 held;
  u32 table;
  ip4_address_t addr;
  mihomo_fakeip_result_t result;
  if (held && unformat (input, "name"))
    {
      char name[254];
      if (!probe.held_name || probe.held_name (held, name))
	return clib_error_return (0, "missing held name");
      vlib_cli_output (vm, "%s", name);
      return 0;
    }
  if (held && unformat (input, "release"))
    {
      if (!probe.release)
	return clib_error_return (0, "missing release symbol");
      probe.release (held);
      held = 0;
      return 0;
    }
  bool hold = unformat (input, "hold");
  if ((hold && held) || !unformat (input, "%u %U", &table, unformat_ip4_address, &addr))
    return clib_error_return (0, "expected [hold] table address or release");
  typeof (mihomo_fakeip_lookup) *lookup = hold ? probe.hold : probe.lookup;
  if (!lookup || lookup (table, addr, &result))
    vlib_cli_output (vm, "missing");
  else
    {
      if (hold)
	held = result.handle;
      vlib_cli_output (vm, "%s", result.name);
    }
  return 0;
}

VLIB_CLI_COMMAND (mapping_probe_command, static) = {
  .path = "test mihomo mapping",
  .function = mapping_command,
};

static clib_error_t *
probe_init (vlib_main_t *vm)
{
  probe.held_name = vlib_get_plugin_symbol ("mihomo_dns_plugin.so", "mihomo_fakeip_held_name");
  probe.release = vlib_get_plugin_symbol ("mihomo_dns_plugin.so", "mihomo_fakeip_release");
  probe.lookup = vlib_get_plugin_symbol ("mihomo_dns_plugin.so", "mihomo_fakeip_lookup");
  probe.hold = vlib_get_plugin_symbol ("mihomo_dns_plugin.so", "mihomo_fakeip_hold");
  probe.resolve = vlib_get_plugin_symbol ("mihomo_dns_plugin.so", "mihomo_dns_resolve");
  probe.resolve_in = vlib_get_plugin_symbol ("mihomo_dns_plugin.so", "mihomo_dns_resolve_in");
  if (!probe.resolve || !probe.resolve_in)
    return clib_error_return (0, "missing DNS resolver symbols");
  return 0;
}

VLIB_INIT_FUNCTION (probe_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Native DNS test caller",
  .default_disabled = 1,
};
