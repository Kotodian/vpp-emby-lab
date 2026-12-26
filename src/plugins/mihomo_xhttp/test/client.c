/* SPDX-License-Identifier: Apache-2.0 */

#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <vnet/session/session.h>
#include <mihomo_xhttp/xhttp.h>

typedef struct
{
  mihomo_xhttp_endpoint_t ep;
  u64 handle;
  u32 size, sent, received, errors, owner;
  bool paused;
  mihomo_xhttp_event_t event;
} probe_t;

static const mihomo_xhttp_vft_t *api;
static probe_t probes[128];
static u32 count;
static u32 *held;
static u32 pool_size, held_owner;

static void
notify (u64 cookie, u64 handle, mihomo_xhttp_event_t event)
{
  probe_t *p = &probes[cookie];
  p->event = event;
  p->handle = handle;
  p->owner = vlib_get_thread_index ();
  u8 block[4096];
  if (event == XHTTP_READY || event == XHTTP_WRITABLE)
    while (p->sent < p->size)
      {
	u32 n = clib_min (p->size - p->sent, sizeof (block));
	for (u32 i = 0; i < n; i++)
	  block[i] = (p->sent + i) % 251;
	int rv = api->write (handle, block, n);
	if (rv < 0)
	  {
	    p->errors++;
	    return;
	  }
	p->sent += rv;
	if (rv < n)
	  break;
      }
  if (event == XHTTP_READABLE && !p->paused)
    {
      int n;
      while ((n = api->read (handle, block, sizeof (block))) > 0)
	for (int i = 0; i < n; i++)
	  p->errors += block[i] != (p->received++ % 251);
      p->errors += n < 0;
    }
}

static void
open_on_worker (void *arg)
{
  u32 id = pointer_to_uword (arg);
  if (api->open (&probes[id].ep, id, notify))
    notify (id, ~0ULL, XHTTP_FAILED);
}

static void
resume (void *arg)
{
  u32 i = pointer_to_uword (arg);
  probes[i].paused = false;
  notify (i, probes[i].handle, XHTTP_READABLE);
}

static clib_error_t *
test_client (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  mihomo_xhttp_endpoint_t ep = { .is_ip4 = true };
  u32 port, size, id;
  u8 *name = 0, *path = 0;

  if (!api)
    {
      api = mihomo_xhttp_get ();
      if (!api || api->attach ())
	{
	  api = 0;
	  return clib_error_return (0, "attach failed");
	}
    }
  /* Hold spare Session slots under the CLI barrier. Leave exactly enough
   * for TLS to complete before HTTP receives the connected callback. */
  u32 thread;
  if (unformat (input, "pressure %u", &thread))
    {
      if (thread >= vlib_get_n_threads () || held)
	return clib_error_return (0, "invalid pressure owner");
      session_worker_t *wrk = session_main_get_worker (thread);
      held_owner = thread;
      pool_size = pool_max_len (wrk->sessions);
      while (pool_free_elts (wrk->sessions) > POOL_REALLOC_SAFE_ELT_THRESH)
	{
	  session_t *s = session_alloc (thread);
	  vec_add1 (held, s->session_index);
	}
      vlib_cli_output (vm, "held %u", vec_len (held));
      return 0;
    }
  if (unformat (input, "release") && held)
    {
      session_worker_t *wrk = session_main_get_worker (held_owner);
      u32 *index;
      vec_foreach (index, held)
	session_free (pool_elt_at_index (wrk->sessions, *index));
      vec_free (held);
      if (pool_size != pool_max_len (wrk->sessions))
	return clib_error_return (0, "session pool grew");
      return 0;
    }
  if (unformat (input, "show"))
    {
      for (u32 i = 0; i < count; i++)
	{
	  probe_t *p = &probes[i];
	  vlib_cli_output (vm, "id %u owner %u event %u sent %u received %u errors %u", i, p->owner,
			   p->event, p->sent, p->received, p->errors);
	}
      mihomo_xhttp_stats_t s;
      u32 owner = 0;
      unformat (input, "%u", &owner);
      if (api->stats (owner, &s))
	return clib_error_return (0, "invalid stats owner");
      vlib_cli_output (vm, "parents %u streams %u peak %u rx %u tx %u blocked %llu reused %llu",
		       s.parents, s.streams, s.peak_streams, s.peak_rx_fifo, s.peak_tx_fifo,
		       s.blocked, s.reused);
      return 0;
    }
  if (unformat (input, "resume %u", &id) && id < count && probes[id].paused)
    {
      session_send_rpc_evt_to_thread_force (probes[id].owner, resume,
					    uword_to_pointer (id, void *));
      return 0;
    }
  if (count == ARRAY_LEN (probes) ||
      !unformat (input, "open %U %u %s %s %u", unformat_ip4_address, &ep.ip.ip4, &port, &name,
		 &path, &size) ||
      port > 65535 || vec_len (name) > sizeof (ep.hostname) || vec_len (path) > sizeof (ep.path))
    {
      vec_free (name);
      vec_free (path);
      return clib_error_return (0, "invalid open");
    }
  ep.port = clib_host_to_net_u16 (port);
  clib_memcpy_fast (ep.hostname, name, vec_len (name));
  clib_memcpy_fast (ep.path, path, vec_len (path));
  vec_free (name);
  vec_free (path);
  probes[count] = (probe_t){ .size = size, .paused = unformat (input, "pause"), .event = ~0 };
  u32 owner;
  if (unformat (input, "on %u", &owner))
    {
      if (owner >= vlib_get_n_threads ())
	return clib_error_return (0, "invalid owner");
      probes[count].ep = ep;
      session_send_rpc_evt_to_thread_force (owner, open_on_worker,
					    uword_to_pointer (count, void *));
      count++;
      return 0;
    }
  int rv = api->open (&ep, count, notify);
  if (rv)
    return clib_error_return (0, "open failed %d", rv);
  count++;
  return 0;
}

VLIB_CLI_COMMAND (test_command, static) = {
  .path = "test mihomo xhttp",
  .short_help = "test mihomo xhttp open <ip4> <port> <hostname> <path> <bytes> [pause] [on "
		"<worker>] | resume <id> | show [worker] | pressure <worker> | release",
  .function = test_client,
};

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Mihomo XHTTP test caller",
  .default_disabled = 1,
};
