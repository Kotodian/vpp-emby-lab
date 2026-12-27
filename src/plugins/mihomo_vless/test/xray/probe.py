#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run with the VPP build directory and a local Xray executable."""

import select
import sys
import tempfile
import time
from pathlib import Path

from vpp_papi import VPPApiClient
from vpp_papi.vpp_stats import VPPStats

from endpoint import USER, TARGET, endpoint
from policy import check, node, wait_for
from run import Bridges, instance, peer


class Direct(peer.Peer):
    def process(self):
        self.buf += self.rx.read()
        if b"\r\n\r\n" in self.buf:
            self.tx.write(b"HTTP/1.1 599 Unavailable\r\nContent-Length: 0\r\n\r\n")


def exercise(api, root, workers, echo, upstream, proxy):
    def cli(command):
        reply = api.cli_inband(cmd=command)
        check(reply)
        return reply.reply

    cli("session enable")
    cli("create packet-generator interface pg0")
    cli("set int ip address pg0 192.0.2.1/24")
    cli("set int state pg0 up")
    cli("set ip neighbor pg0 192.0.2.2 02:00:00:00:02:02 static")
    worker = int(bool(workers))
    if proxy:
        check(api.mihomo_vless_add_del(is_add=True, **node("/lab", USER)))
        check(api.mihomo_session_outbound_add_del(is_add=True, name="local"))
        bridge = Bridges(root, cli, worker, upstream)
        port = echo.getsockname()[1]
    else:
        check(api.mihomo_outbound_add_del(is_add=True, name="local", action=1))
        bridge = Direct(root, "ok", cli, worker)
        cli(f"packet-generator capture pg0 pcap {bridge.capture}")
        port = 443

    def start(id, timeout=4000, address=None, channel=api):
        return channel.mihomo_probe_start(
            id=id,
            outbound="local",
            host="health.example",
            path="/check?q=1",
            address=address or (TARGET if proxy else "192.0.2.2"),
            port=port,
            timeout_ms=timeout,
        )

    def wait(id, pump=None):
        deadline = time.monotonic() + 6
        while True:
            if pump:
                pump()
            reply = api.mihomo_probe_get(id=id)
            check(reply)
            if reply.state:
                assert reply.delay_ms > 0
                assert api.mihomo_probe_get(id=id).retval < 0
                print(workers, proxy, id, reply, flush=True)
                return reply
            assert time.monotonic() < deadline, cli("show session verbose")
            time.sleep(0.005)

    check(start(1))
    assert start(1).retval < 0
    connection = None
    request = b""

    def pump():
        nonlocal connection, request
        bridge.pump()
        if not connection and select.select([echo], [], [], 0)[0]:
            connection, _ = echo.accept()
        if connection and select.select([connection], [], [], 0)[0]:
            data = connection.recv(4096)
            request += data
            if data and b"\r\n\r\n" in request:
                connection.sendall(
                    b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n"
                )

    try:
        reply = wait(1, pump)
        if not proxy:
            request = bridge.buf
        assert reply.state == 1 and reply.status == (204 if proxy else 599), request
        assert request.startswith(b"HEAD /check?q=1 HTTP/1.1\r\n"), request
        assert f"\r\nHost: health.example:{port}\r\n".encode() in request, request
        check(start(2))
        check(api.mihomo_probe_cancel(id=2))
        assert wait(2).state == 4
        check(start(3, 100))
        assert wait(3).state == 3
        if not proxy:
            check(start(4, 500, "203.0.113.42"))
            assert wait(4).state in (2, 3)
            for i in range(32):
                check(start(i + 10))
            assert start(42).retval < 0
            for i in range(32):
                check(api.mihomo_probe_cancel(id=i + 10))
                assert api.mihomo_probe_get(id=i + 10).state == 4
            files = (root.parent / "CMakeFiles").rglob("*.api.json")
            client = VPPApiClient(
                apifiles=[str(f) for f in files], server_address=str(root / "api.sock")
            )
            client.connect("abandoned-probes")
            try:
                check(start(101, channel=client.api))
                assert api.mihomo_probe_get(id=101).retval < 0
                time.sleep(0.03)
            finally:
                client.disconnect()
            stats = VPPStats(str(root / "stats.sock"))
            stats.connect()
            stats.refresh()

            def counters():
                stats.refresh()
                return stats.dump(stats.ls("/mihomo/probe/"))

            wait_for(lambda: counters()["/mihomo/probe/current"] == 0)
            counts = counters()
            print(counts, flush=True)
            assert counts["/mihomo/probe/peak"] == 32
            assert counts["/mihomo/probe/allocation-failures"] == 1
            assert counts["/mihomo/probe/cancelled"] == 34
            check(start(101))
            check(api.mihomo_probe_cancel(id=101))
            assert wait(101).state == 4
            check(api.mihomo_outbound_add_del(is_add=False, name="local"))
        else:
            check(api.mihomo_session_outbound_add_del(is_add=False, name="local"))
            check(api.mihomo_vless_add_del(is_add=False, name="local"))
    finally:
        if connection:
            connection.close()
        if proxy:
            bridge.close()


if __name__ == "__main__":
    build, binary = [Path(arg).resolve() for arg in sys.argv[1:]]
    for workers in (0, 2):
        for proxy in (False, True):
            with tempfile.TemporaryDirectory(dir=build) as tmp:
                root = Path(tmp)
                with endpoint(root, binary, root / "trace") as (
                    echo,
                    upstream,
                ), instance(build, root, workers) as api:
                    exercise(api, root, workers, echo, upstream, proxy)
