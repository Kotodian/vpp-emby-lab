#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run xudp.py BUILD XRAY SS-PEER against isolated loopback services."""

import argparse
import os
import select
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

from scapy.all import IP, UDP

from dialer import interfaces, server, snell
from endpoint import TARGET, USER, endpoint
from policy import check, policy, update
from run import Bridges, drain, instance, peer


def exchange(bridge, echo, port):
    capture = snell.Capture(bridge.cli, bridge.root, "pg1")
    # Two independent SFDP flows. Switch ingress worker after the first burst.
    bursts = ((1, 15), (17, 255, 1200), (1472, 64), (128,) * 36)
    for batch, sizes in enumerate(bursts):
        packets = []
        expected = {}
        for sport in (49000, 49001):
            if batch == 1:
                # Oversized frames must be consumed without blocking the next datagram.
                packets.append(
                    IP(src=snell.CLIENT, dst=TARGET)
                    / UDP(sport=sport, dport=port)
                    / os.urandom(8193)
                )
            for size in sizes:
                payload = bytes([sport % 256]) + os.urandom(size - 1)
                packets.append(
                    IP(src=snell.CLIENT, dst=TARGET)
                    / UDP(sport=sport, dport=port)
                    / payload
                )
                expected[sport, payload] = payload
        snell.Bridge.send(bridge, packets, "pg2", 0 if batch else bridge.worker)
        deadline = time.monotonic() + 10
        while expected:
            bridge.pump()
            if echo:
                while select.select([echo], [], [], 0)[0]:
                    data, addr = echo.recvfrom(65535)
                    assert data in expected.values()
                    echo.sendto(data, addr)
            for ip in capture.packets():
                if UDP not in ip:
                    continue
                assert (ip.src, ip.dst, ip[UDP].sport) == (TARGET, snell.CLIENT, port)
                udp = ip[UDP]
                assert (
                    not ip.frag and not ip.flags.MF and ip.len == ip.ihl * 4 + udp.len
                )
                payload = bytes(udp.payload)[: udp.len - 8]
                del expected[udp.dport, payload]
            assert time.monotonic() < deadline, [(k[0], len(k[1])) for k in expected]
            time.sleep(0.002)


def run(args, workers, via_ss):
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        target_port = None
        if via_ss:
            keys = os.urandom(16)
            addr, proc = stack.enter_context(server(args.ss, 1, keys))
            target_port = addr[1]
        echo, upstream = stack.enter_context(
            endpoint(root, args.xray.resolve(), root / "trace", target_port, udp=True)
        )
        plugins = ["mihomo_ss"] if via_ss else []
        api = stack.enter_context(
            instance(args.build.resolve(), root, workers, plugins)
        )

        def cli(cmd):
            result = api.cli_inband(cmd=cmd)
            check(result)
            return result.reply

        cli("session enable")
        busy = stack.enter_context(
            policy(api, cli, root, args.mihomod, root / "daemon.log", USER, xudp=True)
        )
        interfaces(cli)
        (vless,) = api.mihomo_vless_dump()
        assert vless.xudp
        member = dict(group="media", outbound="exit")
        if via_ss:
            check(
                api.mihomo_ss_add_del(
                    is_add=True,
                    name="exit",
                    server=TARGET,
                    port=target_port,
                    cipher=1,
                    key_count=1,
                    keys=keys.ljust(256, b"\0"),
                    udp=True,
                    require_dialer=True,
                )
            )
            check(api.mihomo_session_outbound_add_del(is_add=True, name="exit"))
            check(api.mihomo_dialer_add_del(is_add=True, name="exit", dialer="local"))
            check(api.mihomo_group_member_add_del(is_add=True, **member))
            check(api.mihomo_group_select(**member))
        bridge = Bridges(root, cli, int(bool(workers)), upstream)
        stack.callback(bridge.close)
        stats = peer.Counters(root, bridge.worker)
        stack.callback(stats.segment.disconnect)
        try:
            exchange(
                bridge,
                None if via_ss else echo,
                9000 if via_ss else echo.getsockname()[1],
            )
            drops = stats.segment["/mihomo/session/udp-tx-drops"]
            assert sum(row[0] for row in drops) == 2, drops
            update(api, busy, active=True, xudp=True)
            assert 1 <= len(bridge.connections) <= 2
            drain(bridge, stats, concurrent_dials=len(bridge.connections))
            if busy:
                update(api, busy, active=False, xudp=True)
            (vless,) = api.mihomo_vless_dump()
            assert vless.xudp
        except Exception:
            for cmd in ("show mihomo session", "show session verbose", "show errors"):
                print(cli(cmd))
            raise
        cli("set int ip address pg2 203.0.113.1/24 del")
        cli("set int ip table pg2 0")
        if via_ss:
            assert select.select([proc.stdout], [], [], 2)[0]
            assert proc.stdout.readline().split()[:2] == ["udp", f"{TARGET}:9000"]
            check(api.mihomo_group_select(group="media", outbound="local"))
            check(api.mihomo_group_member_add_del(is_add=False, **member))
            check(api.mihomo_dialer_add_del(is_add=False, name="exit"))
            check(api.mihomo_session_outbound_add_del(is_add=False, name="exit"))
            check(api.mihomo_ss_add_del(is_add=False, name="exit"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("build", "xray", "ss"):
        parser.add_argument(key, type=Path)
    parser.add_argument("--mihomod", type=Path)
    args = parser.parse_args()
    for workers in (0, 2):
        for via_ss in ((False,) if args.mihomod else (False, True)):
            run(args, workers, via_ss)
            print("PASS", workers, "SS via XUDP" if via_ss else "XUDP", flush=True)
