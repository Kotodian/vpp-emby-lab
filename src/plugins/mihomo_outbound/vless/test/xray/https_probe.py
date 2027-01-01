#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run https_probe.py BUILD XRAY against isolated PG and loopback peers."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from itertools import product
from pathlib import Path
import re
import ssl
import subprocess
import tempfile
import threading
import time

from scapy.all import DNS, DNSRR, IP, UDP, rdpcap, wrpcap

from endpoint import TARGET, USER, endpoint, keypair
from policy import check, node, wait_for
from run import Bridges, instance, peer


def serve(root, listener, received=None, release=None, status=599):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(root / "cert.pem", root / "key.pem")
    ctx.set_alpn_protocols(["http/1.1"])
    names = []
    ctx.set_servername_callback(lambda sock, name, context: names.append(name))
    listener.settimeout(6)
    with listener.accept()[0] as conn:
        conn.settimeout(6)
        try:
            tls = ctx.wrap_socket(conn, server_side=True)
        except ssl.SSLError:
            return names, b""
        with tls:
            request = b""
            while b"\r\n\r\n" not in request:
                data = tls.recv(4096)
                assert data and len(request) < 8192
                request += data
            if received:
                received.set()
            if release is not None:
                assert release.wait(6)
                assert not tls.recv(1)
            else:
                tls.sendall(
                    f"HTTP/1.1 {status} Probe\r\nContent-Length: 0\r\n\r\n".encode()
                )
            return names, request


def direct_dns(api, cli, root, worker, settings):
    """Cancel, expire and flush waiting probes before resolving a reused ID."""
    cli("create packet-generator interface pg1")
    cli("set int ip address pg1 203.0.113.1/24")
    cli("set int state pg1 up")
    cli("set ip neighbor pg1 203.0.113.53 02:00:00:00:02:53 static")
    capture = root / "dns.pcap"
    cli(f"packet-generator capture pg1 pcap {capture}")

    def enable():
        check(
            api.mihomo_dns_config(
                enable=True, capacity=32, server="203.0.113.53", timeout_ms=3000
            )
        )

    def query(n):
        wait_for(
            lambda: capture.exists()
            and capture.stat().st_size > 24
            and len(rdpcap(str(capture))) >= n
        )
        return rdpcap(str(capture))[n - 1]

    def expect(state, ident=1):
        deadline = time.monotonic() + 3
        while True:
            result = api.mihomo_probe_get(id=ident)
            check(result)
            if result.state:
                assert result.state == state and not result.status, result
                return
            assert time.monotonic() < deadline
            time.sleep(0.005)

    enable()
    for n, state in enumerate((4, 3, 5), 1):
        options = dict(
            settings, host=f"pending{n}.example", timeout_ms=200 if state == 3 else 2000
        )
        check(api.mihomo_probe_start(**options))
        query(n)
        if state == 4:
            check(api.mihomo_probe_cancel(id=1))
        if state == 5:
            check(api.mihomo_dns_config(enable=False))
        expect(state)
    enable()
    check(api.mihomo_probe_start(**settings))
    q = query(4)
    # Two probes share one outstanding name. Cancelling the second must
    # leave the first waiter attached to the original slot.
    check(api.mihomo_probe_start(**dict(settings, id=2)))
    check(api.mihomo_probe_cancel(id=2))
    expect(4, 2)
    assert q[DNS].qd.qname == b"health.example."
    reply = (
        IP(src=q[IP].dst, dst=q[IP].src)
        / UDP(sport=53, dport=q[UDP].sport)
        / DNS(
            id=q[DNS].id,
            qr=1,
            qd=q[DNS].qd,
            an=DNSRR(rrname=q[DNS].qd.qname, ttl=30, rdata="192.0.2.2"),
        )
    )
    path = root / "answer.pcap"
    wrpcap(str(path), [reply])
    cli(
        f"packet-generator new {{ name answer limit 1 worker {worker} node ip4-input interface pg1 pcap {path} }}"
    )
    cli("packet-generator enable-stream answer")


def cancel_handshake(api, cli, root, workers, stats):
    """Complete outer TLS and accept the first POST, withholding the VLESS reply."""
    transport = peer.Peer(root, "post-timeout", cli, int(bool(workers)))
    cli(f"packet-generator capture pg0 pcap {transport.capture}")
    check(
        api.mihomo_probe_start(
            id=10,
            outbound="local",
            host="health.example",
            port=443,
            address=TARGET,
            path="/check",
            timeout_ms=15000,
            tls=True,
        )
    )
    transport.until(lambda: transport.chunks and not transport.posts)
    assert not api.mihomo_probe_get(id=10).state
    assert sum(stats.values("streams")) == 2
    check(api.mihomo_probe_cancel(id=10))
    assert api.mihomo_probe_get(id=10).state == 4

    def released():
        transport.pump()
        stats.segment.refresh()
        return (
            stats.drained()
            and not re.search(r"pairs [1-9]", cli("show mihomo session"))
            and not stats.segment["/mihomo/probe/current"]
        )

    wait_for(released, timeout=2)

    def disconnected():
        transport.pump()
        return not re.search(
            r"active fifos: [1-9]", cli("show segment-manager segments")
        )

    wait_for(disconnected, timeout=5)
    cli("packet-generator capture pg0 disable")
    print("PASS", workers, "cancel during encrypted handshake", flush=True)


def run(build, binary, workers, proxy, case, encrypted=False):
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(1) as pool:
        root = Path(tmp)
        public_key, decryption = keypair(binary) if encrypted else (None, "none")
        with endpoint(
            root, binary, root / "trace", probe=True, decryption=decryption
        ) as (
            listener,
            upstream,
        ), instance(
            build, root, workers
        ) as api:

            def cli(command):
                reply = api.cli_inband(cmd=command)
                check(reply)
                return reply.reply

            cli("session enable")
            cli("create packet-generator interface pg0")
            cli("set int ip address pg0 192.0.2.1/24")
            cli("set int state pg0 up")
            cli("set ip neighbor pg0 192.0.2.2 02:00:00:00:02:02 static")
            if proxy:
                check(
                    api.mihomo_vless_add_del(
                        is_add=True, **node("/lab", USER, public_key=public_key)
                    )
                )
                check(api.mihomo_session_outbound_add_del(is_add=True, name="local"))
            else:
                check(api.mihomo_outbound_add_del(is_add=True, name="local", action=1))
            check(api.mihomo_group_add_del(is_add=True, name="media"))
            member = dict(group="media", outbound="local")
            check(api.mihomo_group_member_add_del(is_add=True, **member))
            check(api.mihomo_group_select(**member))
            stats = peer.Counters(root, int(bool(workers)))
            if encrypted and case == "cancel":
                cancel_handshake(api, cli, root, workers, stats)
            bridge = Bridges(
                root,
                cli,
                int(bool(workers)),
                upstream if proxy else listener.getsockname(),
            )
            address = TARGET if proxy else "192.0.2.2"
            host = address if case == "ip" else "health.example"
            if case == "wrong":
                host = "wrong.example"
            port = listener.getsockname()[1] if proxy else 443
            silent = case in ("cancel", "timeout")
            received = threading.Event()
            release = threading.Event()
            cert_root = root
            if case == "untrusted":
                cert_root = root / "untrusted"
                cert_root.mkdir()
                subprocess.run(
                    [
                        "openssl",
                        "req",
                        "-x509",
                        "-newkey",
                        "rsa:2048",
                        "-nodes",
                        "-keyout",
                        "key.pem",
                        "-out",
                        "cert.pem",
                        "-days",
                        "1",
                        "-subj",
                        "/CN=health.example",
                        "-addext",
                        "subjectAltName=DNS:health.example",
                    ],
                    cwd=cert_root,
                    stderr=subprocess.DEVNULL,
                    check=True,
                )
            future = pool.submit(
                serve, cert_root, listener, received, release if silent else None
            )
            try:
                settings = dict(
                    id=1,
                    outbound="local",
                    host=host,
                    port=port,
                    address="0.0.0.0" if case in ("domain", "ip") else address,
                    path="/check?q=1",
                    timeout_ms=1500 if case == "timeout" else 4000,
                    tls=True,
                )
                if not proxy and case == "domain":
                    direct_dns(api, cli, root, int(bool(workers)), settings)
                else:
                    check(api.mihomo_probe_start(**settings))
                deadline = time.monotonic() + 7
                cancelled = False
                while True:
                    bridge.pump()
                    if case == "cancel" and received.is_set() and not cancelled:
                        check(api.mihomo_probe_cancel(id=1))
                        cancelled = True
                    reply = api.mihomo_probe_get(id=1)
                    check(reply)
                    if reply.state:
                        break
                    assert time.monotonic() < deadline
                    time.sleep(0.002)
                release.set()
                expected = {"cancel": 4, "timeout": 3, "wrong": 2, "untrusted": 2}.get(
                    case, 1
                )
                assert reply.state == expected and reply.delay_ms, (case, reply)
                assert reply.status == (599 if expected == 1 else 0), reply
                assert api.mihomo_probe_get(id=1).retval < 0
                while not future.done():
                    bridge.pump()
                    assert time.monotonic() < deadline
                    time.sleep(0.005)
                names, request = future.result()
                assert names == [None if case == "ip" else host], names
                if case in ("wrong", "untrusted"):
                    assert not request
                else:
                    authority = host if port == 443 else f"{host}:{port}"
                    assert request.startswith(b"HEAD /check?q=1 HTTP/1.1\r\n"), request
                    assert f"\r\nHost: {authority}\r\n".encode() in request, request
                if not proxy and case == "domain":
                    check(api.mihomo_dns_config(enable=False))
                assert api.mihomo_group_usage_dump()[0].idle_ms == (1 << 64) - 1
                deadline = time.monotonic() + 12
                while True:
                    bridge.pump()
                    fifos = re.findall(
                        r"active fifos: (\d+)", cli("show segment-manager segments")
                    )
                    if (
                        fifos
                        and not any(map(int, fifos))
                        and (not proxy or stats.drained())
                    ):
                        break
                    assert time.monotonic() < deadline, fifos
                    time.sleep(0.02)
                peer.check_ports(cli)
                check(api.mihomo_group_member_add_del(is_add=False, **member))
                check(api.mihomo_group_add_del(is_add=False, name="media"))
                if proxy:
                    check(
                        api.mihomo_session_outbound_add_del(is_add=False, name="local")
                    )
                    check(api.mihomo_vless_add_del(is_add=False, name="local"))
                else:
                    check(api.mihomo_outbound_add_del(is_add=False, name="local"))
                print(
                    "PASS",
                    workers,
                    proxy,
                    case,
                    reply.state,
                    reply.status,
                    fifos,
                    flush=True,
                )
            except Exception:
                for cmd in (
                    "show session verbose",
                    "show mihomo session",
                    "show errors",
                ):
                    print(cli(cmd))
                raise
            finally:
                release.set()
                bridge.close()
                stats.segment.disconnect()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--encrypted", action="store_true")
    args = parser.parse_args()
    build, binary = args.build.resolve(), args.binary.resolve()
    proxies = (True,) if args.encrypted else (False, True)
    for workers, proxy in product((0, 2), proxies):
        for case in ("name", "ip", "wrong", "untrusted", "cancel", "timeout", "domain"):
            run(build, binary, workers, proxy, case, args.encrypted)
