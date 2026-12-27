#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run from the VPP root with Scapy and MetaCubeX/mihomo Alpha
1014944feda7d78a1fb37bac6ace5e79a443cfb2.

PYTHONPATH=src/vpp-api/python:/home/lqk/build/vpp-emby-lab/deps/python \
  python3 -B src/plugins/mihomo_snell/test/peer/run.py \
  /home/lqk/build/vpp-emby-lab/m14-peer/mihomo \
  /home/lqk/build/vpp-emby-lab/m14-peer --build build-root/build-m14-peer

Omit --build for the upstream client/server self-test alone.
"""

import argparse
import base64
import json
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager
from itertools import product
from struct import unpack_from

from scapy.all import Ether, IP, TCP, UDP, wrpcap
from vpp_papi import VPPApiClient
from vpp_papi.vpp_stats import VPPStats

TARGET = "198.51.100.9"
CLIENT = "203.0.113.2"
SERVER = "192.0.2.2"
MODES = ("default", "unshaped")
# IPv4 Snell request header is 9 bytes. Return traffic must fit one IP packet.
MTU = 1500
UDP_LIMIT = MTU - 28
PRESSURE = (16374,) * 6
BURSTS = (
    (1,),
    (15, 16, 17, 255, 256, 1200, 1471, 1472),
    (1473, 4096, 16373),
    PRESSURE,
    (16374, 0, 7),
)


def scenario(mode, reject=False):
    return dict(
        Mode=mode,
        PSK=os.urandom(32),
        UserKey=os.urandom(255 if mode == "default" else 0),
        Target=f"{TARGET}:9000",
        Packets=[
            dict(
                Request=os.urandom(n), Reply=os.urandom(n if n <= UDP_LIMIT + 1 else 64)
            )
            for burst in (() if reject else BURSTS)
            for n in burst
        ],
    )


def encode(case):
    return json.dumps(case, default=lambda b: base64.b64encode(b).decode()).encode()


@contextmanager
def instance(build, root, workers, dialer=False):
    plugins = next(build.glob("lib*/**/vpp_plugins/mihomo_snell_plugin.so")).parent
    names = "acl sfdp_services mihomo mihomo_session mihomo_snell"
    if dialer:
        names += " mihomo_ss"
    enabled = " ".join(
        f"plugin {name}_plugin.so {{ enable }}" for name in names.split()
    )
    sock = root / "api.sock"
    config = f"""
unix {{ nodaemon runtime-dir {root} }}
api-segment {{ prefix {root.name} }}
socksvr {{ socket-name {sock} }}
statseg {{ socket-name {root}/stats.sock }}
buffers {{ page-size 4K }}
plugins {{ path {plugins} plugin default {{ disable }} {enabled} }}
sfdp {{ sessions-log2 10 tenants-log2 4 sessions-per-thread-cache-log2 1
       eviction-sessions-margin 0 timer-interval 0.02 }}
tcp {{ timewait-time 1 }}
"""
    if workers:
        main, first, second = sorted(os.sched_getaffinity(0))[:3]
        config += f"cpu {{ main-core {main} corelist-workers {first},{second} }}"
    with subprocess.Popen([build / "bin/vpp", *config.split()], cwd=root) as proc:
        try:
            deadline = time.monotonic() + 10
            while not sock.exists():
                assert (
                    proc.poll() is None and time.monotonic() < deadline
                ), "VPP startup"
                time.sleep(0.02)
            files = (build / "CMakeFiles").rglob("*.api.json")
            client = VPPApiClient(
                apifiles=[str(f) for f in files], server_address=str(sock)
            )
            client.connect("snell-peer")
            try:
                tasks = Path(f"/proc/{proc.pid}/task")
                initial = set(tasks.iterdir())
                assert len(initial) == workers + 1, initial

                def check_threads():
                    assert (
                        set(tasks.iterdir()) == initial
                    ), "unexpected VPP thread change"

                yield client.api, check_threads
                check_threads()
                print(
                    "VPP threads",
                    sorted((task / "comm").read_text().strip() for task in initial),
                )
            finally:
                client.disconnect()
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


def check(reply):
    assert reply.retval == 0, reply.retval


def credentials(api, case, active):
    def add(psk, key):
        return api.mihomo_snell_add_del(
            is_add=True,
            name="local",
            server=case.get("Server", SERVER),
            require_dialer="Server" in case,
            port=443,
            mode=MODES.index(case["Mode"]),
            psk=psk,
            psk_len=len(psk),
            userkey=key,
            userkey_len=len(key),
        )

    psk, key = case["PSK"], case["UserKey"]
    other_psk = psk[:-1] + bytes([psk[-1] ^ 1])
    other_key = key[:-1] + bytes([key[-1] ^ 1]) if key else b"x"
    if active:
        check(add(psk, key))
        assert add(other_psk, key).retval == -155
        assert add(psk, other_key).retval == -155
    else:
        check(add(other_psk, other_key))
        check(add(psk, other_key))
        check(add(psk, key))


@contextmanager
def policy(api, cli, case):
    cli("session enable")
    cli("ip table add 101")
    cli("sfdp tenant add 101 context 101")
    cli("set sfdp timeout tenant 101 established 2")
    for direction in ("forward", "reverse"):
        cli(
            f"set sfdp services tenant 101 sfdp-l4-lifecycle mihomo-output-ip4 {direction}"
        )
    for i, network in enumerate(("192.0.2", "203.0.113", "203.0.113")):
        cli(f"create packet-generator interface pg{i}")
        if i == 2:
            cli("set int ip table pg2 101")
        cli(f"set int ip address pg{i} {network}.1/24")
        if i == 1:
            cli(f"set interface mtu ip4 {MTU} pg1")
        cli(f"set int state pg{i} up")
        cli(f"set ip neighbor pg{i} {network}.2 02:00:00:00:02:02 static")
    mode = MODES.index(case["Mode"])
    credentials(api, case, active=False)
    (node,) = api.mihomo_snell_dump()
    assert (node.name, str(node.server), node.port, node.mode) == (
        "local",
        case.get("Server", SERVER),
        443,
        mode,
    )
    assert node.require_dialer == ("Server" in case)
    assert not hasattr(node, "psk") and not hasattr(node, "userkey")
    member = dict(group="media", outbound="local")
    rule = dict(table_id=101, group="media", prefix="198.51.100.0/24")
    check(api.mihomo_session_outbound_add_del(is_add=True, name="local"))
    check(api.mihomo_group_add_del(is_add=True, name="media"))
    check(api.mihomo_group_member_add_del(is_add=True, **member))
    check(api.mihomo_group_select(**member))
    check(api.mihomo_fib_rule_add_del(is_add=True, **rule))
    yield
    check(api.mihomo_fib_rule_add_del(is_add=False, **rule))
    check(api.mihomo_group_member_add_del(is_add=False, **member))
    check(api.mihomo_group_add_del(is_add=False, name="media"))
    check(api.mihomo_session_outbound_add_del(is_add=False, name="local"))
    check(api.mihomo_snell_add_del(is_add=False, name="local"))
    assert not list(api.mihomo_snell_dump())
    cli("set int ip address pg2 203.0.113.1/24 del")
    cli("set int ip table pg2 0")


class Capture:
    """Consume only complete pcap records while PG appends packets."""

    def __init__(self, cli, root, interface):
        self.path = root / f"{interface}.pcap"
        self.offset = 24
        cli(f"packet-generator capture {interface} pcap {self.path}")

    def packets(self):
        if not self.path.exists():
            return
        with self.path.open("rb") as capture:
            capture.seek(self.offset)
            data = capture.read()
        while len(data) >= 16:
            size, wire = unpack_from("<II", data, 8)
            if len(data) < 16 + size:
                break
            assert size == wire, "truncated PG capture"
            packet = Ether(data[16 : 16 + size])
            self.offset += 16 + size
            data = data[16 + size :]
            if IP in packet:
                yield packet[IP]


class Bridge:
    """Relay one PG TCP connection to the upstream server on loopback."""

    def __init__(self, cli, root, worker, sock):
        self.cli, self.root, self.worker, self.sock = cli, root, worker, sock
        self.tcp = Capture(cli, root, "pg0")
        self.udp = Capture(cli, root, "pg1")
        self.seq, self.ack = 100, None
        self.closed = False
        self.replies = []

    def send(self, packets, interface, worker):
        path = self.root / "send.pcap"
        wrpcap(str(path), packets)
        self.cli(
            f"packet-generator new {{ name send limit {len(packets)} worker {worker} "
            f"node ip4-input interface {interface} pcap {path} }}"
        )
        self.cli("packet-generator enable-stream send")
        time.sleep(0.01)
        self.cli("packet-generator delete send")

    def segment(self, flags, data=b""):
        tcp = TCP(sport=443, dport=self.port, seq=self.seq, ack=self.ack, flags=flags)
        tcp.window = 65535
        self.seq += len(data) + int("S" in flags) + int("F" in flags)
        return IP(src=SERVER, dst="192.0.2.1") / tcp / data

    def pump(self):
        packets = []
        ack = False
        for ip in self.tcp.packets():
            assert ip.dst == SERVER and ip[TCP].dport == 443
            tcp = ip[TCP]
            if tcp.flags.S:
                assert self.ack is None, "unexpected second connection"
                self.port = tcp.sport
                self.ack = (tcp.seq + 1) & 0xFFFFFFFF
                packets.append(self.segment("SA"))
                continue
            assert tcp.sport == self.port
            payload = bytes(tcp.payload)[: ip.len - 4 * (ip.ihl + tcp.dataofs)]
            if payload:
                ack = True
                if tcp.seq == self.ack:
                    self.sock.sendall(payload)
                    self.ack = (self.ack + len(payload)) & 0xFFFFFFFF
            if tcp.flags.R or tcp.flags.F:
                if tcp.flags.F:
                    self.ack = (self.ack + 1) & 0xFFFFFFFF
                    packets.append(self.segment("FA"))
                self.closed = True
                self.sock.shutdown(socket.SHUT_WR)
        if not self.closed and select.select([self.sock], [], [], 0)[0]:
            data = self.sock.recv(16384)
            assert data, "peer exited before SFDP timeout"
            for i in range(0, len(data), 1200):
                packets.append(self.segment("PA", data[i : i + 1200]))
        if ack and not packets and not self.closed:
            packets.append(self.segment("A"))
        if packets:
            self.send(packets, "pg0", self.worker)
        for ip in self.udp.packets():
            assert (ip.src, ip.dst, ip.proto) == (TARGET, CLIENT, 17)
            assert ip.flags.DF and not ip.flags.MF and not ip.frag, ip.summary()
            assert ip.len <= MTU, ip.summary()
            udp = ip[UDP]
            assert (udp.sport, udp.dport) == (9000, 49000)
            assert ip.len == 4 * ip.ihl + udp.len
            self.replies.append(bytes(udp.payload)[: udp.len - 8])


def exchange(api, bridge, case, check_threads):
    expected = []
    start = 0
    # Seed the owner on worker 1, then hand off a burst from worker 0.
    for burst in BURSTS:
        end = start + len(burst)
        batch = case["Packets"][start:end]
        requests = [p["Request"] for p in batch]
        if end == len(case["Packets"]):
            requests.insert(-1, os.urandom(16375))
        datagrams = [
            IP(src=CLIENT, dst=TARGET) / UDP(sport=49000, dport=9000) / data
            for data in requests
        ]
        if burst == PRESSURE:
            # Withhold TCP ACKs until the 64 KiB TX FIFO has filled.
            bridge.send(datagrams[:3], "pg2", bridge.worker)
            bridge.send(datagrams[3:], "pg2", bridge.worker)
        else:
            bridge.send(datagrams, "pg2", 0 if start else bridge.worker)
        expected.extend(p["Reply"] for p in batch if len(p["Reply"]) <= UDP_LIMIT)
        deadline = time.monotonic() + 8
        while len(bridge.replies) < len(expected):
            bridge.pump()
            assert not bridge.closed and time.monotonic() < deadline, (
                len(bridge.replies),
                len(expected),
            )
            time.sleep(0.002)
        assert bridge.replies == expected, [len(p) for p in bridge.replies]
        check_threads()
        if start == 0:
            credentials(api, case, active=True)
        (flow,) = api.sfdp_session_dump()
        assert flow.thread_index == (2 if bridge.worker else 0)
        start = end
    assert "outbound local refs 1" in bridge.cli("show mihomo flows")
    return expected


def exercise(api, bridge, case, check_threads):
    cli = bridge.cli
    reject = not case["Packets"]
    if reject:
        probe = IP(src=CLIENT, dst=TARGET) / UDP(sport=49000, dport=9000) / b"probe"
        bridge.send([probe], "pg2", bridge.worker)
        expected = []
    else:
        expected = exchange(api, bridge, case, check_threads)
    idle = time.monotonic()
    deadline = idle + 15
    while True:
        bridge.pump()
        if bridge.closed and not reject:
            assert time.monotonic() - idle >= 1, "premature TCP close"
        status = cli("show mihomo session")
        sessions = cli("show session verbose")
        fifos = re.findall(r"active fifos: (\d+)", cli("show segment-manager segments"))
        if (
            bridge.closed
            and not list(api.sfdp_session_dump())
            and not re.search(r"pairs [1-9]", status)
            and SERVER not in sessions
            and CLIENT not in sessions
            and fifos
            and not any(map(int, fifos))
        ):
            break
        assert time.monotonic() < deadline, (status, sessions, fifos)
        time.sleep(0.02)
    counts = re.findall(r"accepted (\d+) released (\d+)", status)
    assert sum(int(a) for a, _ in counts) == 1 and all(
        a == b for a, b in counts
    ), status
    assert "outbound local refs 0" in cli("show mihomo flows")
    assert bridge.replies == expected
    segment = VPPStats(socketname=str(bridge.root / "stats.sock"))
    try:
        blocked = sum(row[0] for row in segment["/mihomo/snell/blocked"])
        if "Server" in case:
            blocked += sum(row[0] for row in segment["/mihomo/ss/tcp/blocked"])
        assert reject or blocked > 0, blocked
        # The injected 16375-byte datagram exceeds the Snell request limit.
        drops = sum(row[0] for row in segment["/mihomo/session/udp-tx-drops"])
        forwarded = sum(row[0] for row in segment["/mihomo/session/forwarded-bytes"])
        if not reject:
            assert drops == 1, drops
            assert forwarded == sum(
                len(packet["Request"]) for packet in case["Packets"]
            ), forwarded
        for name, count in (
            ("opened", 1),
            ("ready", int(not reject)),
            ("closed", 1),
            ("errors", int(reject)),
            ("tx-packets", len(case["Packets"])),
            # Snell hands the DF packet to IPv4, which enforces the route MTU.
            ("rx-packets", len(case["Packets"])),
            ("dropped", int(not reject)),
        ):
            rows = segment[f"/mihomo/snell/{name}"]
            assert sum(row[0] for row in rows) == count, (name, rows)
    finally:
        segment.disconnect()
    print(
        "PG replies",
        [len(p) for p in bridge.replies],
        "released",
        counts,
        "FIFOs",
        fifos,
        "blocked",
        blocked,
        "idle seconds",
        round(time.monotonic() - idle, 2),
    )


def run(build, root, workers, binary, case):
    with instance(build, root, workers) as (api, check_threads):

        def cli(command):
            result = api.cli_inband(cmd=command)
            assert result.retval == 0, (command, result)
            return result.reply

        with policy(api, cli, case), subprocess.Popen(
            [binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE
        ) as peer:
            try:
                peer.stdin.write(encode(case))
                peer.stdin.close()
                port = int(peer.stdout.readline())
                with socket.create_connection(("127.0.0.1", port), 5) as sock:
                    bridge = Bridge(cli, root, int(bool(workers)), sock)
                    exercise(api, bridge, case, check_threads)
                assert peer.wait(timeout=5) == 0
                print(peer.stdout.read().decode().strip(), flush=True)
            except Exception:
                for cmd in (
                    "show mihomo session",
                    "show session verbose",
                    "show errors",
                ):
                    print(cli(cmd))
                raise
            finally:
                if peer.poll() is None:
                    peer.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mihomo", type=Path)
    parser.add_argument("work", type=Path)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--workers", type=int, choices=(0, 2))
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    os.environ.update(TMPDIR=str(work), GOWORK="off")
    subprocess.run(
        ["go", "test", "-mod=readonly", "-count=1", "./transport/snell"],
        cwd=args.mihomo,
        check=True,
    )
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        binary = Path(tmp) / "server"
        subprocess.run(
            [
                "go",
                "build",
                "-mod=readonly",
                "-o",
                binary,
                Path(__file__).resolve().with_name("server.go"),
            ],
            cwd=args.mihomo,
            check=True,
        )
        for mode in MODES:
            subprocess.run(
                [binary, "-self"], input=encode(scenario(mode)), check=True, timeout=20
            )
        if args.build:
            for workers in [args.workers] if args.workers is not None else [0, 2]:
                for mode, reject in product(MODES, (False, True)):
                    print(f"PG {workers} workers {mode} reject={reject}", flush=True)
                    with tempfile.TemporaryDirectory(dir=work) as directory:
                        run(
                            args.build.resolve(),
                            Path(directory),
                            workers,
                            binary,
                            scenario(mode, reject),
                        )


if __name__ == "__main__":
    main()
