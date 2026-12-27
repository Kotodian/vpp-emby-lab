#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run udp.py BUILD SS-PEER with the same environment as tcp.py."""

import argparse
import os
import re
import socket
import sys
import tempfile
import time
from pathlib import Path

from scapy.all import IP, UDP
from sspeer import CASES, CIPHERS, configure, instance, remove, server

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "mihomo_snell/test/peer"))
from run import Bridge, CLIENT, TARGET


def receive(capture, count):
    packets = []
    deadline = time.monotonic() + 3
    while len(packets) < count:
        packets.extend(p for p in capture.packets() if UDP in p)
        assert time.monotonic() < deadline, (len(packets), count)
        time.sleep(0.002)
    assert len(packets) == count
    return packets


def exercise(api, cli, root, workers, cfg, address, peer):
    cli("set sfdp timeout tenant 101 established 2")
    cli("set interface mtu ip4 1500 pg0")
    worker = int(bool(workers))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect(address)
        sock.settimeout(3)
        bridge = Bridge(cli, root, worker, sock)
        for port, sizes in [(9000, (1, 128, 1200)), (53, (20, 899, 900))]:
            data = [os.urandom(n) for n in sizes]
            request = IP(src=CLIENT, dst=TARGET) / UDP(sport=49000, dport=port)
            bridge.send([request / d for d in data], "pg2", worker)
            replies = []
            for packet in receive(bridge.tcp, len(data)):
                assert packet.dst == cfg["server"] and packet.flags.DF
                assert packet[UDP].dport == cfg["port"]
                sock.send(bytes(packet[UDP].payload)[: packet[UDP].len - 8])
                wire = sock.recv(65535)
                assert peer.stdout.readline().strip() == (
                    f"udp {TARGET}:{port} {len(data[len(replies)])}"
                )
                replies.append(wire)
            assert api.mihomo_ss_add_del(is_add=True, **dict(cfg, udp=False)).retval < 0
            response = IP(src=packet.dst, dst=packet.src) / UDP(
                sport=packet[UDP].dport, dport=packet[UDP].sport
            )
            bad = replies[0][:-1] + bytes([replies[0][-1] ^ 1])
            batch = [bad, replies[2], replies[0], replies[2], replies[1]]
            bridge.send([response / d for d in batch], "pg0", 0)
            for ip, index in zip(receive(bridge.udp, 3), (2, 0, 1)):
                assert (ip.src, ip.dst, ip.flags.DF) == (TARGET, CLIENT, True)
                assert (ip[UDP].sport, ip[UDP].dport) == (port, 49000)
                assert bytes(ip[UDP].payload)[: ip[UDP].len - 8] == data[index]
            bridge.send([response / replies[0]], "pg0", 0)
            bridge.send([request / os.urandom(1460)], "pg2", worker)
            assert not any(UDP in p for p in bridge.udp.packets())
            assert not any(UDP in p for p in bridge.tcp.packets())
    deadline = time.monotonic() + 8
    while list(api.sfdp_session_dump()) or re.search(
        r"pairs [1-9]", cli("show mihomo session")
    ):
        assert time.monotonic() < deadline
        time.sleep(0.05)
    remove(api)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("peer", type=Path)
    args = parser.parse_args()
    for workers in (0, 2):
        for cipher, count in CASES:
            keys = os.urandom(count * (16 if cipher == 1 else 32))
            with tempfile.TemporaryDirectory() as tmp, server(
                args.peer, cipher, keys
            ) as upstream:
                root = Path(tmp)
                with instance(args.build, root, workers) as api:

                    def cli(cmd):
                        reply = api.cli_inband(cmd=cmd)
                        assert reply.retval == 0, (cmd, reply)
                        return reply.reply

                    cfg = configure(api, cli, cipher, keys)
                    try:
                        exercise(api, cli, root, workers, cfg, *upstream)
                    except Exception:
                        for cmd in (
                            "show mihomo session",
                            "show session verbose",
                            "show errors",
                        ):
                            print(cli(cmd))
                        raise
                    print("PASS", workers, CIPHERS[cipher], count, flush=True)


if __name__ == "__main__":
    main()
