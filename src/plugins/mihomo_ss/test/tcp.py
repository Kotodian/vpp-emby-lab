#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run from the VPP root with Scapy and src/vpp-api/python on PYTHONPATH.

python3 -B src/plugins/mihomo_ss/test/tcp.py build-root/build-mihomo-five /path/to/ss-peer
"""

import argparse
import os
import re
import select
import socket
import sys
import tempfile
from pathlib import Path

from scapy.all import IP, TCP
from vpp_papi.vpp_stats import VPPStats

from sspeer import CASES, CIPHERS, check, configure, instance, remove, server

# Reuse the existing client-side PG handshake, capture and packet injection.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "mihomo_vless/test/xray"))
from run import BODY, FIRST, TARGET, Capture, Client, peer


class Bridge:
    segment = peer.Peer.segment
    send = peer.Peer.send

    def __init__(self, cli, root, worker, upstream, corrupt):
        self.cli, self.root, self.worker = cli, root, worker
        self.sock, self.corrupt = upstream, corrupt
        self.capture = Capture(cli, "pg0", root / "upstream.pcap")
        self.seq, self.ack = 100, None

    def pump(self):
        packets = []
        ack = False
        for packet, _, _ in self.capture.packets():
            ip, tcp = packet[IP], packet[TCP]
            assert ip.dst == "192.0.2.2" and tcp.dport == 443
            if tcp.flags.S:
                assert self.ack is None
                self.ack = (tcp.seq + 1) & 0xFFFFFFFF
                self.port = tcp.sport
                packets.append(self.segment("SA"))
                continue
            if tcp.flags.F:
                self.ack = (tcp.seq + 1) & 0xFFFFFFFF
                ack = True
            data = bytes(tcp.payload)[: ip.len - 4 * (ip.ihl + tcp.dataofs)]
            if data and tcp.seq == self.ack:
                self.sock.sendall(data)
                self.ack = (self.ack + len(data)) & 0xFFFFFFFF
                ack = True
        if select.select([self.sock], [], [], 0)[0]:
            data = self.sock.recv(16384)
            if self.corrupt and data:
                data = data[:-1] + bytes([data[-1] ^ 1])
                self.corrupt = False
            for pos in range(0, len(data), 1200):
                packets.append(self.segment("PA", data[pos : pos + 1200]))
        if ack and not packets:
            packets.append(self.segment("A"))
        if packets:
            self.send(packets)


def exchange(api, bridge, proc, cfg, corrupt, depth=1, on_ready=None):
    first, target = FIRST, TARGET
    if cfg["cipher"] == 2 and cfg["key_count"] == 1:
        target = "media.example"
        first = b"GET / HTTP/1.1\r\nHost: media.example\r\n\r\n"
        proto = dict(
            count=1,
            ports=[dict(first=9000, last=9000)] + [dict(first=0, last=0)] * 15,
            override_destination=True,
        )
        config = dict(
            enable=True,
            parse_pure_ip=True,
            timeout_ms=1000,
            max_bytes=8192,
            http=proto,
            tls=proto,
            force_dns_mapping=False,
        )
        check(api.mihomo_sniff_set(config=config))
    client = Client(bridge, 9000, 4000)
    client.worker = 0
    client.send("S")
    client.until(lambda: client.ack)
    client.send("PA", first)
    if corrupt:
        client.until(lambda: client.closed)
        assert client.closed == "reset" and not client.data
    else:
        client.until(lambda: len(client.data) >= len(first))
        assert api.mihomo_ss_add_del(is_add=True, **dict(cfg, port=444)).retval < 0
        check(api.mihomo_ss_add_del(is_add=True, **cfg))
        if on_ready:
            on_ready()
        # Hold upstream ACKs until the 64 KiB TX FIFO blocks, then resume.
        client.send("PA", BODY[:48000])
        client.send("PA", BODY[48000:80000])
        client.until(lambda: len(client.data) >= len(first) + 80000)
        for pos in range(80000, len(BODY), 32000):
            data = BODY[pos : pos + 32000]
            client.send("PA", data)
            client.until(lambda: len(client.data) >= len(first) + pos + len(data))
        assert client.data == first + BODY
        if cfg["key_count"] > 1:
            bridge.send([bridge.segment("FA")])
            client.until(lambda: client.closed)
            assert client.closed == "fin"
        else:
            client.send("RA")
    assert select.select([proc.stdout], [], [], 2)[0]
    assert proc.stdout.readline().strip() == f"tcp {target}:9000"
    client.until(
        lambda: not re.search(r"pairs [1-9]", bridge.cli("show mihomo session"))
    )
    stats = VPPStats(str(bridge.root / "stats.sock"))
    stats.connect()
    try:

        def total(name):
            return sum(row[0] for row in stats[f"/mihomo/ss/tcp/{name}"])

        assert total("opened") == total("closed") == depth
        assert total("errors") == int(corrupt)
        if depth == 1:
            assert total("rx-bytes") == len(client.data)
            assert total("tx-bytes") == (len(first) if corrupt else len(client.data))
        else:
            assert total("rx-bytes") > depth * len(client.data)
            assert total("tx-bytes") > depth * len(client.data)
        if not corrupt:
            assert total("blocked") > 0
        print("bytes", len(client.data), "blocked", total("blocked"), flush=True)
    finally:
        stats.disconnect()


def exercise(build, binary, workers, cipher, count, corrupt):
    print(workers, CIPHERS[cipher], count, "corrupt" if corrupt else "echo", flush=True)
    keys = os.urandom(count * (16 if cipher == 1 else 32))
    with tempfile.TemporaryDirectory(dir=build) as tmp, server(
        binary, cipher, keys
    ) as (upstream, proc):
        root = Path(tmp)
        with instance(build, root, workers) as api:

            def cli(cmd):
                reply = api.cli_inband(cmd=cmd)
                assert reply.retval == 0, (cmd, reply)
                return reply.reply

            cfg = configure(api, cli, cipher, keys)
            with socket.create_connection(upstream, timeout=5) as sock:
                bridge = Bridge(cli, root, int(workers > 0), sock, corrupt)
                exchange(api, bridge, proc, cfg, corrupt)
            remove(api)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    for workers in (0, 2):
        for cipher, count in CASES:
            exercise(args.build.resolve(), args.binary, workers, cipher, count, False)
        exercise(args.build.resolve(), args.binary, workers, 1, 2, True)
