/* SPDX-License-Identifier: Apache-2.0 */
#include <mihomo_dns/resolve.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>

/* One outstanding test operation. The CLI runs under the worker barrier
   and returns before the selected thread processes its interrupt. */
static struct
{
  __typeof__ (mihomo_dns_resolve) *resolve;
  __typeof__ (mihomo_dns_resolve_in) *resolve_in;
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

static clib_error_t *
probe_init (vlib_main_t *vm)
{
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
