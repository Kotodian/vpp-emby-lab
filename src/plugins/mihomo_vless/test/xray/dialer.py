#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run dialer.py BUILD XRAY SS-PEER SNELL-PEER with the upstream Go test servers."""

import argparse
import importlib.util
import os
import select
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

from scapy.all import IP, UDP
from endpoint import TARGET, USER, endpoint
from policy import check, configure, remove
from run import BODY, Bridges, Client, drain, instance, peer

PLUGINS = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PLUGINS / "mihomo_ss/test"))
from sspeer import server

spec = importlib.util.spec_from_file_location(
    "snell", PLUGINS / "mihomo_snell/test/peer/run.py"
)
snell = importlib.util.module_from_spec(spec)
spec.loader.exec_module(snell)


@contextmanager
def backend(args, protocol):
    if protocol == "ss":
        keys = os.urandom(16)
        with server(args.ss, 1, keys) as (addr, proc):
            yield addr[1], proc, dict(
                cipher=1, key_count=1, keys=keys.ljust(256, b"\0")
            )
        return
    case = snell.scenario("default")
    case["CloseAfterReply"] = True
    case["Packets"] = [dict(Request=b"through xray", Reply=b"snell echo")]
    with subprocess.Popen(
        [args.snell.resolve()], stdin=subprocess.PIPE, stdout=subprocess.PIPE
    ) as proc:
        try:
            proc.stdin.write(snell.encode(case))
            proc.stdin.close()
            yield int(proc.stdout.readline()), proc, dict(
                psk=case["PSK"],
                psk_len=len(case["PSK"]),
                userkey=case["UserKey"],
                userkey_len=len(case["UserKey"]),
            )
        finally:
            if proc.poll() is None:
                proc.terminate()


def tcp(bridge, proc):
    client = Client(bridge, 9000, 49000)
    client.worker = 0
    client.send("S")
    client.until(lambda: client.ack)
    for offset in range(0, len(BODY), 32000):
        data = BODY[offset : offset + 32000]
        client.send("PA", data)
        client.until(lambda: len(client.data) >= offset + len(data))
    assert client.data == BODY
    assert select.select([proc.stdout], [], [], 2)[0]
    assert proc.stdout.readline().strip() == f"tcp {TARGET}:9000"
    client.send("RA")


def udp(bridge):
    capture = snell.Capture(bridge.cli, bridge.root, "pg1")
    request = IP(src=snell.CLIENT, dst=snell.TARGET) / UDP(sport=49000, dport=9000)
    snell.Bridge.send(bridge, [request / b"through xray"], "pg2", 0)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        bridge.pump()
        for ip in capture.packets():
            if UDP in ip:
                assert (ip.src, ip.dst) == (snell.TARGET, snell.CLIENT)
                assert (ip[UDP].sport, ip[UDP].dport) == (9000, 49000)
                assert bytes(ip[UDP].payload)[: ip[UDP].len - 8] == b"snell echo"
                return
        time.sleep(0.002)
    raise AssertionError("Snell timeout")


def interfaces(cli):
    cli("set sfdp timeout tenant 101 established 3")
    for i, network in enumerate(("192.0.2", "203.0.113", "203.0.113")):
        cli(f"create packet-generator interface pg{i}")
        if i == 2:
            cli("set int ip table pg2 101")
        cli(f"set int ip address pg{i} {network}.1/24")
        cli(f"set int state pg{i} up")
        cli(f"set ip neighbor pg{i} {network}.2 02:00:00:00:02:02 static")


def run(args, workers, protocol, relay=False):
    with ExitStack() as stack, tempfile.TemporaryDirectory() as tmp, backend(
        args, protocol
    ) as (
        port,
        proc,
        cfg,
    ):
        root = Path(tmp)
        plugins = ["mihomo_" + protocol]
        target_port = port
        if relay:
            plugins.append("mihomo_ss")
            keys = os.urandom(16)
            addr, outer = stack.enter_context(
                server(args.ss, 1, keys, f"{TARGET}:{port}", f"127.0.0.1:{port}")
            )
            target_port = addr[1]
        with endpoint(root, args.xray.resolve(), root / "trace", target_port) as (
            _,
            upstream,
        ), instance(args.build.resolve(), root, workers, plugins) as api:

            def cli(cmd):
                result = api.cli_inband(cmd=cmd)
                check(result)
                return result.reply

            cli("session enable")
            configure(api, cli, USER)
            interfaces(cli)
            add_del = getattr(api, f"mihomo_{protocol}_add_del")
            check(
                add_del(
                    is_add=True,
                    name="exit",
                    server=TARGET,
                    port=port,
                    require_dialer=True,
                    **cfg,
                )
            )
            check(api.mihomo_session_outbound_add_del(is_add=True, name="exit"))
            if relay:
                check(
                    api.mihomo_ss_add_del(
                        is_add=True,
                        name="relay",
                        server=TARGET,
                        port=target_port,
                        cipher=1,
                        key_count=1,
                        keys=keys.ljust(256, b"\0"),
                        require_dialer=True,
                    )
                )
                check(api.mihomo_session_outbound_add_del(is_add=True, name="relay"))
                check(
                    api.mihomo_dialer_add_del(is_add=True, name="relay", dialer="local")
                )
            check(
                api.mihomo_dialer_add_del(
                    is_add=True, name="exit", dialer="relay" if relay else "local"
                )
            )
            member = dict(group="media", outbound="exit")
            check(api.mihomo_group_member_add_del(is_add=True, **member))
            check(api.mihomo_group_select(**member))
            bridge = Bridges(root, cli, int(bool(workers)), upstream)
            stats = peer.Counters(root, bridge.worker)
            try:
                if protocol == "ss":
                    tcp(bridge, proc)
                else:
                    udp(bridge)
                    assert proc.wait(timeout=3) == 0
                drain(bridge, stats)
            except Exception:
                for cmd in (
                    "show mihomo session",
                    "show session verbose",
                    "show errors",
                ):
                    print(cli(cmd))
                raise
            finally:
                stats.segment.disconnect()
                bridge.close()
            check(api.mihomo_group_select(group="media", outbound="local"))
            check(api.mihomo_group_member_add_del(is_add=False, **member))
            check(api.mihomo_dialer_add_del(is_add=False, name="exit"))
            check(api.mihomo_session_outbound_add_del(is_add=False, name="exit"))
            check(add_del(is_add=False, name="exit"))
            if relay:
                assert select.select([outer.stdout], [], [], 2)[0]
                assert outer.stdout.readline().strip() == f"tcp {TARGET}:{port}"
                check(api.mihomo_dialer_add_del(is_add=False, name="relay"))
                check(api.mihomo_session_outbound_add_del(is_add=False, name="relay"))
                check(api.mihomo_ss_add_del(is_add=False, name="relay"))
            remove(api)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("build", "xray", "ss", "snell"):
        parser.add_argument(key, type=Path)
    args = parser.parse_args()
    for workers in (0, 2):
        for protocol in ("ss", "snell"):
            run(args, workers, protocol)
            print("PASS", workers, protocol, flush=True)
        run(args, workers, "snell", relay=True)
        print("PASS", workers, "snell via ss via vless", flush=True)
