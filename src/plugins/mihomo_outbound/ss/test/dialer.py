#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run dialer.py BUILD SS-PEER tcp|udp with the environment of tcp.py."""

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import re
import select
import socket
import tempfile
import time

from sspeer import check, configure, instance, remove, server


def udp_exchange(api, cli, root, worker, address, echo):
    from scapy.all import IP, UDP
    from udp import Bridge, CLIENT, TARGET, receive

    cli("set sfdp timeout tenant 101 established 2")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect(address)
        sock.settimeout(3)
        bridge = Bridge(cli, root, worker, sock)
        payload = os.urandom(200)
        request = IP(src=CLIENT, dst=TARGET) / UDP(sport=49000, dport=9000)
        bridge.send([request / payload], "pg2", worker)
        (pkt,) = receive(bridge.tcp, 1)
        assert pkt.dst == "192.0.2.2" and pkt.flags.DF and pkt[UDP].dport == 443
        sock.send(bytes(pkt[UDP].payload)[: pkt[UDP].len - 8])
        wire = sock.recv(65535)
        assert select.select([echo.stdout], [], [], 2)[0]
        assert echo.stdout.readline().strip() == f"udp {TARGET}:9000 {len(payload)}"
        reply = IP(src=pkt.dst, dst=pkt.src) / UDP(sport=443, dport=pkt[UDP].sport)
        bridge.send([reply / wire, reply / wire], "pg0", 0)
        (received,) = receive(bridge.udp, 1)
        assert received.src == TARGET and received.dst == CLIENT and received.flags.DF
        assert bytes(received[UDP].payload)[: received[UDP].len - 8] == payload
    idle(api, cli)
    return bridge


def idle(api, cli):
    deadline = time.monotonic() + 8
    while list(api.sfdp_session_dump()) or re.search(
        r"pairs [1-9]", cli("show mihomo session")
    ):
        assert time.monotonic() < deadline
        time.sleep(0.05)


def select_member(api, name):
    check(
        api.mihomo_group_lb_update(
            group="via", mode=1, count=1, members=[dict(name=name, active=True)]
        )
    )


def reject_paths(api, cli, bridge, nodes):
    from scapy.all import IP, UDP
    from udp import CLIENT, TARGET, receive

    # Keep the source reachable so an unintended direct connection is visible.
    source = dict(nodes[0], server="192.0.2.2")
    check(api.mihomo_ss_add_del(is_add=True, **source))

    def send(port):
        request = IP(src=CLIENT, dst=TARGET) / UDP(sport=port, dport=9000)
        bridge.send([request / b"test"], "pg2", bridge.worker)
        idle(api, cli)

    select_member(api, "local")
    send(49001)
    check(api.mihomo_dialer_add_del(is_add=False, name="local"))
    send(49002)
    check(api.mihomo_dialer_add_del(is_add=True, name="local", dialer="REJECT"))
    send(49003)
    check(api.mihomo_ss_add_del(is_add=True, **dict(nodes[1], udp=False)))
    check(api.mihomo_dialer_add_del(is_add=True, name="local", dialer="hop1"))
    send(49004)
    assert not list(bridge.tcp.packets())
    check(api.mihomo_dialer_add_del(is_add=True, name="local", dialer="DIRECT"))
    send(49005)
    (pkt,) = receive(bridge.tcp, 1)
    assert pkt.dst == source["server"] and pkt[UDP].dport == source["port"]


def run(args, workers, depth):
    worker = int(bool(workers))
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=args.build)))
        api = stack.enter_context(instance(args.build, root, workers))

        def cli(cmd):
            reply = api.cli_inband(cmd=cmd)
            assert reply.retval == 0, (cmd, reply)
            return reply.reply

        keys = os.urandom(32)
        cfg = configure(api, cli, 2, keys)
        cfg.update(server="192.0.2.10", port=7100, require_dialer=True)
        check(api.mihomo_ss_add_del(is_add=True, **cfg))
        address, echo = stack.enter_context(server(args.peer, 2, keys))
        nodes = [cfg]
        forwarders = []
        for i in range(1, depth):
            cipher = 1 if i % 2 else 2
            keys = os.urandom(16 if cipher == 1 else 32)
            previous = nodes[-1]
            expected = f"{previous['server']}:{previous['port']}"
            address, proc = stack.enter_context(
                server(args.peer, cipher, keys, expected, f"{address[0]}:{address[1]}")
            )
            forwarders.append((proc, expected))
            last = i == depth - 1
            node = dict(
                cfg,
                name=f"hop{i}",
                server="192.0.2.2" if last else f"192.0.2.{10+i}",
                port=443 if last else 7100 + i,
                cipher=cipher,
                keys=keys.ljust(256, b"\0"),
                require_dialer=not last,
            )
            check(api.mihomo_ss_add_del(is_add=True, **node))
            check(api.mihomo_session_outbound_add_del(is_add=True, name=node["name"]))
            nodes.append(node)
        group = depth == 3
        if group:
            check(api.mihomo_group_add_del(is_add=True, name="via"))
            select_member(api, "hop1")
        for i in reversed(range(depth - 1)):
            via = group and i == 0
            binding = dict(
                name=nodes[i]["name"],
                is_group=via,
                dialer="via" if via else nodes[i + 1]["name"],
            )
            check(api.mihomo_dialer_add_del(is_add=True, **binding))
            check(api.mihomo_dialer_add_del(is_add=True, **binding))
        assert len(list(api.mihomo_dialer_dump())) == depth - 1
        if not group:
            assert (
                api.mihomo_dialer_add_del(
                    is_add=True, name=nodes[-1]["name"], dialer="local"
                ).retval
                < 0
            )
        if depth == 8:
            extra = dict(nodes[-1], name="overflow")
            check(api.mihomo_ss_add_del(is_add=True, **extra))
            assert (
                api.mihomo_dialer_add_del(
                    is_add=True, name=nodes[-1]["name"], dialer="overflow"
                ).retval
                < 0
            )
            check(api.mihomo_ss_add_del(is_add=False, name="overflow"))

        def switch():
            select_member(api, "local")
            assert api.mihomo_dialer_add_del(is_add=False, name="local").retval < 0
            assert (
                api.mihomo_ss_add_del(is_add=True, **dict(nodes[1], port=9999)).retval
                < 0
            )

        try:
            if args.proto == "tcp":
                from tcp import Bridge, exchange

                with socket.create_connection(address, timeout=5) as sock:
                    bridge = Bridge(cli, root, worker, sock, False)
                    exchange(
                        api, bridge, echo, cfg, False, depth, switch if group else None
                    )
            else:
                bridge = udp_exchange(api, cli, root, worker, address, echo)
                if group:
                    reject_paths(api, cli, bridge, nodes)
            for proc, expected in forwarders:
                assert select.select([proc.stdout], [], [], 2)[0]
                assert proc.stdout.readline().split()[:2] == [args.proto, expected]
        except Exception:
            for cmd in ("show mihomo session", "show session verbose", "show errors"):
                print(cli(cmd))
            raise
        for node in nodes[:-1]:
            check(api.mihomo_dialer_add_del(is_add=False, name=node["name"]))
        if group:
            check(api.mihomo_group_lb_update(group="via", count=0, members=[]))
            check(api.mihomo_group_add_del(is_add=False, name="via"))
        for node in nodes[1:]:
            check(api.mihomo_session_outbound_add_del(is_add=False, name=node["name"]))
            check(api.mihomo_ss_add_del(is_add=False, name=node["name"]))
        assert not list(api.mihomo_dialer_dump())
        remove(api)
        print(
            "PASS",
            args.proto,
            workers,
            depth,
            "group" if group else "named",
            flush=True,
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("peer", type=Path)
    parser.add_argument("proto", choices=["tcp", "udp"])
    args = parser.parse_args()
    args.build = args.build.resolve()
    for workers in (0, 2):
        for depth in (2, 3, 8):
            run(args, workers, depth)
