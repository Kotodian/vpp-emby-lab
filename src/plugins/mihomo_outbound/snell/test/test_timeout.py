#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run with the same build and Python path as test_config.py, plus Scapy."""

import argparse
from pathlib import Path
import re
import tempfile
import time

from scapy.all import IP, TCP, UDP
from peer.run import Bridge, CLIENT, TARGET, instance, policy, scenario
from vpp_papi.vpp_stats import VPPStats


def check_timeout(api, workers, root):
    def cli(command):
        result = api.cli_inband(cmd=command)
        assert result.retval == 0, command
        return result.reply

    with policy(api, cli, scenario("unshaped")):
        cli("set sfdp timeout tenant 101 embryonic 1")
        bridge = Bridge(cli, root, int(bool(workers)), None)
        # Reuse the same client tuple after half-open expiry, a partial
        # server salt and an authenticated record header failure.
        probe = IP(src=CLIENT, dst=TARGET) / UDP(sport=49000, dport=9000) / b"probe"
        for count, reply in enumerate((None, b"partial", bytes(39)), 1):
            list(bridge.tcp.packets())  # Drain retransmissions of the previous SYN.
            bridge.send([probe], "pg2", bridge.worker)
            deadline = time.monotonic() + 6
            syn = None
            while not syn:
                syn = next(
                    (p[TCP] for p in bridge.tcp.packets() if p[TCP].flags.S), None
                )
                assert time.monotonic() < deadline, cli("show mihomo session")
                time.sleep(0.01)
            if reply is not None:
                bridge.port = syn.sport
                bridge.ack = (syn.seq + 1) & 0xFFFFFFFF
                bridge.seq = 100
                bridge.send([bridge.segment("SA")], "pg0", bridge.worker)
                while True:
                    hello = next(
                        (
                            p[TCP]
                            for p in bridge.tcp.packets()
                            if p.len > 4 * (p.ihl + p[TCP].dataofs)
                        ),
                        None,
                    )
                    if hello:
                        break
                    assert time.monotonic() < deadline, (
                        count,
                        cli("show session verbose"),
                        cli("show errors"),
                    )
                    time.sleep(0.01)
                bridge.ack = (bridge.ack + len(bytes(hello.payload))) & 0xFFFFFFFF
                bridge.send([bridge.segment("PA", reply)], "pg0", bridge.worker)
            while True:
                status = cli("show mihomo session")
                released = sum(map(int, re.findall(r"released (\d+)", status)))
                if released == count and not re.search(r"pairs [1-9]", status):
                    break
                assert time.monotonic() < deadline, (
                    status,
                    cli("show session verbose"),
                )
                time.sleep(0.02)
            assert not list(api.sfdp_session_dump())
            assert not list(bridge.udp.packets())
            assert "outbound local refs 0" in cli("show mihomo flows")
        stats = VPPStats(socketname=str(root / "stats.sock"))
        try:
            for metric, expected in (
                ("opened", 3),
                ("closed", 3),
                ("ready", 0),
                ("errors", 1),
                ("tx-packets", 0),
            ):
                rows = stats[f"/mihomo/snell/{metric}"]
                assert sum(row[0] for row in rows) == expected, (metric, rows)
        finally:
            stats.disconnect()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--workers", type=int, choices=(0, 2), default=0)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        with instance(args.build.resolve(), root, args.workers) as (api, check_threads):
            check_timeout(api, args.workers, root)
