#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run fakeip.py BUILD XRAY [--workers 0|2] in an isolated network namespace."""

import argparse
import select
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

from scapy.all import DNS, DNSRR, IP, UDP

from dialer import interfaces, snell
from endpoint import TARGET, USER, endpoint
from policy import check, configure, node, wait_for
from run import Bridges, drain, instance, peer


def exercise(build, binary, workers):
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        root = Path(tmp)
        echo, upstream = stack.enter_context(
            endpoint(root, binary, root / "trace", udp=True)
        )
        port = echo.getsockname()[1]
        api = stack.enter_context(instance(build, root, workers))

        def cli(cmd):
            result = api.cli_inband(cmd=cmd)
            check(result)
            return result.reply

        cli("session enable")
        configure(api, cli, USER)
        interfaces(cli)
        cli("set sfdp timeout tenant 101 embryonic 2")
        cli("create packet-generator interface pg3")
        cli("set int ip address pg3 198.51.100.1/24")
        cli("set int state pg3 up")
        server = "198.51.100.53"
        cli(f"set ip neighbor pg3 {server} 02:00:00:00:02:53 static")
        bridge = Bridges(root, cli, int(bool(workers)), upstream)
        stack.callback(bridge.close)
        stats = peer.Counters(root, bridge.worker)
        stack.callback(stats.segment.disconnect)
        resolver = snell.Capture(cli, root, "pg3")
        replies = snell.Capture(cli, root, "pg1")

        def counter(name):
            return sum(map(sum, stats.segment.get_counter("/mihomo/" + name)))

        check(api.mihomo_group_add_del(is_add=True, name="deny"))
        check(api.mihomo_outbound_add_del(is_add=True, name="deny", action=2))
        member = dict(group="deny", outbound="deny")
        check(api.mihomo_group_member_add_del(is_add=True, **member))
        check(api.mihomo_group_select(**member))
        key = dict(kind=2, pattern="test", group="media")
        check(
            api.mihomo_domain_table_replace(domain_table_id=9, count=1, entries=[key])
        )

        def row(kind, group="", index=0):
            return dict(kind=kind, group=group, domain_index=index, prefix="0.0.0.0/0")

        entries = [
            row(11, "deny", 2),
            row(8, index=17),
            row(9, index=443 * 65537),
            row(2),
            row(7, "deny"),
        ]
        check(
            api.mihomo_domain_policy_replace(
                table_id=101, domain_table_id=9, count=len(entries), entries=entries
            )
        )
        check(
            api.mihomo_dns_config(
                enable=True, server=server, capacity=32, timeout_ms=500
            )
        )
        pool = dict(table_id=101, base="198.18.0.0", prefix_len=16, capacity=8, ttl=10)
        check(api.mihomo_fakeip_config(enable=True, pool=pool, count=0, filters=[]))

        def lease(slot, name, ms=8000):
            addr = f"198.18.0.{slot+4}"
            item = dict(address=addr, name=name, remaining_ms=ms)
            check(api.mihomo_fakeip_restore(table_id=101, count=1, leases=[item]))
            return addr

        def burst(addr, sport, values, dport=port, worker=bridge.worker):
            packets = [
                IP(src=snell.CLIENT, dst=addr) / UDP(sport=sport, dport=dport) / data
                for data in values
            ]
            snell.Bridge.send(bridge, packets, "pg2", worker)

        def query(name):
            seen = []

            def received():
                seen.extend(resolver.packets())
                return seen

            wait_for(received)
            (q,) = seen
            assert q.dst == server and q[DNS].qd.qname == name.encode() + b"."
            return q

        def answer(q, address):
            packet = (
                IP(src=server, dst=q.src)
                / UDP(sport=53, dport=q[UDP].sport)
                / DNS(
                    id=q[DNS].id,
                    qr=1,
                    ra=1,
                    qd=q[DNS].qd,
                    an=DNSRR(rrname=q[DNS].qd.qname, ttl=30, rdata=address),
                )
            )
            snell.Bridge.send(bridge, [packet], "pg3", 0)

        def receive(fake, sport, expected):
            sent = []
            received = []

            def pump():
                bridge.pump()
                while select.select([echo], [], [], 0)[0]:
                    data, addr = echo.recvfrom(65535)
                    sent.append(data)
                    echo.sendto(data, addr)
                for ip in replies.packets():
                    assert (ip.src, ip.dst, ip[UDP].sport, ip[UDP].dport) == (
                        fake,
                        snell.CLIENT,
                        port,
                        sport,
                    )
                    received.append(bytes(ip[UDP].payload)[: ip[UDP].len - 8])
                return len(received) >= len(expected)

            wait_for(pump)
            assert sent == received == expected

        blocked = lease(0, "blocked.test")
        burst(blocked, 4000, [b"disabled"])
        time.sleep(0.1)
        assert not list(resolver.packets())
        check(api.mihomo_vless_add_del(is_add=True, xudp=True, **node("/lab", USER)))
        burst(blocked, 4001, [b"reject"] * 3, dport=443)
        time.sleep(0.1)
        assert not list(resolver.packets()) and not counter("session/accepted")

        # Tenant drain cancels both the primary and the deferred datagrams.
        cancelled = lease(4, "cancel.test")
        burst(cancelled, 4006, [b"cancel"] * 8)
        late = query("cancel.test")
        check(api.sfdp_tenant_drain(tenant_id=101, context_id=101))
        answer(late, TARGET)
        wait_for(lambda: not counter("dns/pending"))
        assert not counter("session/accepted")

        # Fill the owner queue past one frame. Expiry must free all slots.
        slow = lease(1, "slow.test")
        burst(slow, 4002, [b"timeout"] * 270)
        query("slow.test")
        wait_for(lambda: counter("dns/timeouts") == 1)
        assert not counter("dns/pending")
        loop = lease(2, "loop.test")
        burst(loop, 4003, [b"loop"] * 3)
        answer(query("loop.test"), blocked)
        wait_for(lambda: not counter("dns/pending"))
        assert not counter("session/accepted")

        # The same owner opens a second tuple from cache. Return packets
        # must retain the original client-visible address and port.
        fake = lease(3, "echo.test", 1800)
        data = [b"one", b"two", b"three"]
        burst(fake, 4004, data)
        q = query("echo.test")
        burst(fake, 4004, [b"four"])
        answer(q, TARGET)
        receive(fake, 4004, data + [b"four"])
        burst(fake, 4005, data)
        receive(fake, 4005, data)
        assert not list(resolver.packets()) and counter("dns/hits") > 0
        wait_for(
            lambda: all(
                str(row.address) != fake
                for row in api.mihomo_fakeip_leases_get(table_id=101).leases
            )
        )
        burst(fake, 4004, [b"pinned"], worker=0)
        receive(fake, 4004, [b"pinned"])
        assert (
            api.mihomo_fakeip_config(
                enable=False, pool=pool, count=0, filters=[]
            ).retval
            < 0
        )
        wait_for(lambda: not list(api.sfdp_session_dump()))
        check(api.mihomo_fakeip_config(enable=False, pool=pool, count=0, filters=[]))
        check(api.mihomo_dns_config(enable=False))
        drain(bridge, stats, concurrent_dials=len(bridge.connections))
        wait_for(lambda: not counter("fakeip/slot_bytes"))
        assert not counter("fakeip/name_bytes") and not counter("fakeip/in_use")
        print("PASS Fake-IP XUDP", workers)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("xray", type=Path)
    parser.add_argument("--workers", type=int, choices=(0, 2), default=0)
    args = parser.parse_args()
    exercise(args.build.resolve(), args.xray.resolve(), args.workers)
