#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run dns.py BUILD XRAY with mihomo_dns_test_plugin and a local Xray binary."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import ssl
from struct import pack
import sys
import tempfile
import time

from endpoint import TARGET, USER, endpoint
from policy import MEMBER, RULE, check, configure, remove
from run import Bridges, drain, instance, peer as xhttp

sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "mihomo_dns"))
from dns_test_client import Probe


def serve(root, listener, doh, silent=False):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(root / "cert.pem", root / "key.pem")
    ctx.set_alpn_protocols(["http/1.1" if doh else "dot"])
    listener.settimeout(8)
    with listener.accept()[0] as conn:
        conn.settimeout(8)
        with ctx.wrap_socket(conn, server_side=True) as tls, tls.makefile("rb") as src:
            if doh:
                assert src.readline().startswith(b"POST /dns-query HTTP/1.1")
                headers = {}
                while (line := src.readline()) != b"\r\n":
                    name, value = line.split(b":", 1)
                    headers[name.lower()] = value.strip()
                size = int(headers[b"content-length"])
            else:
                size = int.from_bytes(src.read(2), "big")
            query = src.read(size)
            assert query[12:] == b"\x04node\x07example\0\0\1\0\1"
            if silent:
                assert not tls.recv(1)
                return
            reply = query[:2] + pack("!5H", 0x8180, 1, 1, 0, 0) + query[12:]
            reply += b"\xc0\x0c" + pack("!HHIH4B", 1, 1, 60, 4, 203, 0, 113, 7)
            header = (
                b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
                + f"Content-Length: {len(reply)}\r\n\r\n".encode()
                if doh
                else pack("!H", len(reply))
            )
            tls.sendall(header + reply)
            tls.recv(1)


def route_lifetime(api, cli, peer, replace):
    leaf = dict(name="dns-leaf", action=1)
    member = dict(group="dns-group", outbound="local")
    check(api.mihomo_outbound_add_del(is_add=True, **leaf))
    check(api.mihomo_group_add_del(is_add=True, name=member["group"]))
    check(api.mihomo_group_member_add_del(is_add=True, **member))
    check(api.mihomo_group_select(**member))
    for _ in range(2):
        check(replace(table_id=0, group=member["group"]))
    assert api.mihomo_group_member_add_del(is_add=False, **member).retval == -155
    failed = api.mihomo_dns_upstreams(
        capacity=32,
        timeout_ms=5000,
        count=2,
        endpoints=[
            dict(peer, table_id=0, group=name) for name in ("dns-leaf", "missing")
        ],
    )
    assert failed.retval < 0
    (row,) = api.mihomo_dns_resolver_dump()
    assert row.item.endpoint.group == member["group"]
    check(api.mihomo_outbound_add_del(is_add=False, **leaf))
    check(api.mihomo_outbound_add_del(is_add=True, **leaf))
    check(replace(table_id=0, group="dns-leaf"))
    check(api.mihomo_group_member_add_del(is_add=False, **member))
    check(api.mihomo_group_add_del(is_add=False, name=member["group"]))
    assert api.mihomo_outbound_add_del(is_add=False, **leaf).retval == -155
    cli("ip table add 102")
    rule = dict(RULE, table_id=102)
    check(api.mihomo_fib_rule_add_del(is_add=True, **rule))
    check(replace(table_id=102, group=""))
    check(api.mihomo_outbound_add_del(is_add=False, **leaf))
    check(api.mihomo_fib_rule_add_del(is_add=False, **rule))
    cli("ip table del 102")
    assert any(entry.table.table_id == 102 for entry in api.ip_table_dump())
    assert replace(table_id=102, group="").retval < 0
    (row,) = api.mihomo_dns_resolver_dump()
    assert row.item.endpoint.table_id == 102
    check(api.mihomo_dns_config(enable=False))
    assert not any(entry.table.table_id == 102 for entry in api.ip_table_dump())


def run(args, workers, doh, silent=False):
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(1) as pool:
        root = Path(tmp)
        with endpoint(root, args.xray.resolve(), root / "trace") as (
            listener,
            upstream,
        ), instance(
            args.build.resolve(), root, workers, ["mihomo_dns_test"]
        ) as api, Probe(
            api, root, workers
        ) as probe:

            def cli(cmd):
                return check_cli(api.cli_inband(cmd=cmd))

            cli("session enable")
            configure(api, cli, USER)
            cli("create packet-generator interface pg0")
            cli("set int ip address pg0 192.0.2.1/24")
            cli("set int state pg0 up")
            cli("set ip neighbor pg0 192.0.2.2 02:00:00:00:02:02 static")
            bridge = Bridges(root, cli, int(bool(workers)), upstream)
            route = dict(group="media") if doh else dict(table_id=101)
            peer = dict(
                server=TARGET,
                port=listener.getsockname()[1],
                hostname="test.example",
                transport=3 if doh else 2,
                **route,
            )
            stats = xhttp.Counters(root, int(bool(workers)))

            def replace(**changes):
                return api.mihomo_dns_upstreams(
                    capacity=32,
                    timeout_ms=2000 if silent else 5000,
                    count=1,
                    endpoints=[dict(peer, **changes)],
                )

            if not silent:
                route_lifetime(api, cli, peer, replace)
            check(replace(table_id=0, group="DIRECT"))
            check(replace(table_id=0, group="local"))
            assert replace(table_id=0, group="local", transport=4).retval < 0
            if not silent:
                # Publish with a direct path, then switch to the local proxy before dialing.
                direct = dict(group="media", outbound="dns-direct")
                check(
                    api.mihomo_outbound_add_del(
                        is_add=True, name="dns-direct", action=1
                    )
                )
                check(api.mihomo_group_member_add_del(is_add=True, **direct))
                check(api.mihomo_group_select(**direct))
                check(replace())
                check(api.mihomo_group_select(**MEMBER))
                check(api.mihomo_group_member_add_del(is_add=False, **direct))
                check(api.mihomo_outbound_add_del(is_add=False, name="dns-direct"))
                if not doh:
                    check(api.mihomo_fib_rule_add_del(is_add=False, **RULE))
                    check(api.mihomo_fib_rule_add_del(is_add=True, **RULE))
            assert replace(table_id=101, group="media").retval < 0
            assert replace(table_id=0, group="missing").retval < 0
            assert replace(table_id=999, group="").retval < 0
            future = pool.submit(serve, root, listener, doh, silent)
            try:
                assert probe.resolve("node.example").state == 1
                deadline = time.monotonic() + 7
                while probe.stats().pending:
                    bridge.pump()
                    if future.done():
                        future.result()
                    assert time.monotonic() < deadline
                    time.sleep(0.001)
                result = probe.resolve("node.example", lookup_only=True)
                if silent:
                    expired = probe.stats()
                    assert expired.timeouts == 1 and not expired.in_use, expired
                else:
                    assert result.address == "203.0.113.7", (result, probe.stats())
                check(api.mihomo_dns_config(enable=False))
                while not future.done():
                    bridge.pump()
                    assert time.monotonic() < deadline
                future.result()
                drain(bridge, stats)
                if silent:
                    # Withdraw during the cold open, before pumping the peer.
                    # Reusing the same resolver must not inherit queued events.
                    for delay in (0, 0.001, 0.01, 0.02):
                        check(replace())
                        assert probe.resolve("node.example").state == 1
                        time.sleep(delay)
                        check(api.mihomo_dns_config(enable=False))
                    drain(bridge, stats, concurrent_dials=4)
                status = cli("show mihomo session")
                counts = re.findall(r"pairs (\d+)", status)
                assert counts and not any(map(int, counts)), status
                remove(api)
            except Exception:
                for cmd in (
                    "show session verbose",
                    "show mihomo session",
                    "show errors",
                ):
                    print(cli(cmd))
                raise
            finally:
                stats.segment.disconnect()
                bridge.close()


def check_cli(reply):
    check(reply)
    return reply.reply


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("xray", type=Path)
    args = parser.parse_args()
    for workers in (0, 2):
        for doh in (True, False):
            for silent in (False, True):
                run(args, workers, doh, silent)
                print(
                    "PASS",
                    workers,
                    "DoH" if doh else "DoT",
                    "timeout" if silent else "reply",
                    flush=True,
                )
