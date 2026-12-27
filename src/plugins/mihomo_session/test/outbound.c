/* SPDX-License-Identifier: Apache-2.0 */

#include <vnet/plugin/plugin.h>
#include <vlib/unix/plugin.h>
#include <vpp/app/version.h>
#include <mihomo_session/pair.h>

static mihomo_session_target_domain_fn *target_domain;

static int
connect_server (vnet_connect_args_t *args, const ip4_address_t *target, u16 target_port,
		u16 server_port)
{
  const ip4_address_t intercepted = { .as_u8 = { 198, 51, 100, 1 } };
  const ip4_address_t server = { .as_u8 = { 198, 51, 100, 9 } };
  u16 port = args->sep.transport_proto == TRANSPORT_PROTO_TCP ? 443 : 5353;
  if (target->as_u32 != intercepted.as_u32 || target_port != clib_host_to_net_u16 (port))
    return -1;
  args->sep.ip.ip4 = server;
  args->sep.port = clib_host_to_net_u16 (server_port);
  return vnet_connect (args);
}

static int
mock_connect (vnet_connect_args_t *args, const ip4_address_t *target, u16 target_port)
{
  const char *name = target_domain (args->api_context);
  if (name && strcmp (name, "media.example"))
    return -1;
  return connect_server (args, target, target_port, name ? 9002 : 9000);
}

static int
alternate_connect (vnet_connect_args_t *args, const ip4_address_t *target, u16 target_port)
{
  return connect_server (args, target, target_port, 9001);
}

static clib_error_t *
mock_outbound_init (vlib_main_t *vm)
{
  mihomo_session_register_fn *register_outbound =
    vlib_get_plugin_symbol ("mihomo_session_plugin.so", "mihomo_session_register_outbound");
  target_domain =
    vlib_get_plugin_symbol ("mihomo_session_plugin.so", "mihomo_session_target_domain");
  char name[] = "alternate";
  if (!target_domain || !register_outbound || register_outbound ("mock", mock_connect) ||
      register_outbound (name, alternate_connect))
    return clib_error_return (0, "cannot attach mock Session outbound");
  /* The registry owns the name after registration. */
  name[0] = 0;
  return 0;
}

VLIB_INIT_FUNCTION (mock_outbound_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Mihomo Session test outbound",
  .default_disabled = 1,
};
