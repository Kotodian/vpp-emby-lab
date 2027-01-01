#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Use Xray-core cb0b20e, Go, OpenSSL and the dependencies of mihomo_outbound/vless/xhttp/test/peer.py.
Pass --mihomod PATH to exercise YAML reload and automatic retry instead of PAPI.
Run from the repo root:

PYTHONPATH=src/vpp-api/python:<scapy-dir> python3 -B src/plugins/mihomo_outbound/vless/test/xray/run.py \
  build-root/build-m152-xray /home/lqk/src/Xray-core /home/lqk/build/vpp-emby-lab/m152-xray
"""

import argparse
import os
import re
import select
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from struct import unpack_from
from uuid import UUID

from scapy.all import Ether, IP, TCP, wrpcap
from vpp_papi import VPPApiClient

from endpoint import USER, TARGET, endpoint
from policy import policy, verify, update, wait_for

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "xhttp/test"))
from xray.run import Bridge, peer

FIRST = b"first fragment"
BODY = peer.pattern(160003)


@contextmanager
def instance(build, root, workers, extra_plugins=()):
    plugins = next(build.glob("lib*/**/vpp_plugins/mihomo_outbound_plugin.so")).parent
    sock = root / "api.sock"
    names = "acl sfdp_services dpdk http tlspicotls mihomo mihomo_dns mihomo_outbound"
    enabled = " ".join(
        f"plugin {n}_plugin.so {{ enable }}" for n in [*names.split(), *extra_plugins]
    )
    config = f"""
unix {{ nodaemon runtime-dir {root} }}
api-segment {{ prefix {root.name} }}
socksvr {{ socket-name {sock} }}
statseg {{ socket-name {root}/stats.sock }}
buffers {{ page-size 4K }}
plugins {{ path {plugins}:{build}/dns-test-plugins plugin default {{ disable }} {enabled} }}
dpdk {{ no-pci no-vmbus no-hugetlb file-prefix {root.name} }}
sfdp {{ sessions-log2 10 tenants-log2 4 sessions-per-thread-cache-log2 1
       eviction-sessions-margin 0 timer-interval 0.02 }}
tls {{ ca-cert-path {root}/cert.pem }}
tcp {{ timewait-time 1 }}
"""
    if workers:
        main, first, second = sorted(os.sched_getaffinity(0))[:3]
        config += f"cpu {{ main-core {main} corelist-workers {first},{second} }}"
    with subprocess.Popen([build / "bin/vpp", *config.split()], cwd=root) as proc:
        try:
            wait_for(lambda: sock.exists() or proc.poll() is not None)
            assert proc.poll() is None
            files = (build / "CMakeFiles").rglob("*.api.json")
            client = VPPApiClient(
                apifiles=[str(f) for f in files], server_address=str(sock)
            )
            client.connect("vless-test")
            try:
                yield client.api
            finally:
                client.disconnect()
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


class Capture:
    """Read complete records while PG is appending to the pcap."""

    def __init__(self, cli, interface, path):
        self.path = path
        self.offset = 24
        cli(f"packet-generator capture {interface} pcap {path}")

    def packets(self):
        if not self.path.exists():
            return
        data = self.path.read_bytes()
        while self.offset + 16 <= len(data):
            size = unpack_from("<I", data, self.offset + 8)[0]
            end = self.offset + 16 + size
            if end > len(data):
                return
            record = data[self.offset : end]
            self.offset = end
            packet = Ether(record[16:])
            if TCP in packet:
                yield packet, data[:24], record


class Bridges:
    """Demultiplex PG capture by TCP port before feeding each M15.1 bridge."""

    def __init__(self, root, cli, worker, upstream):
        self.root = root
        self.cli = cli
        self.worker = worker
        self.upstream = upstream
        self.capture = Capture(cli, "pg0", root / "upstream.pcap")
        self.connections = {}

    def pump(self):
        for packet, header, record in self.capture.packets():
            assert packet[IP].dst == "192.0.2.2" and packet[TCP].dport == 443
            port = packet[TCP].sport
            if port not in self.connections:
                assert packet[TCP].flags.S
                sock = socket.create_connection(self.upstream, 5)
                bridge = Bridge(self.root, "ok", self.cli, self.worker, sock)
                self.connections[port] = bridge
                bridge.capture = self.root / f"tls-{port}.pcap"
                bridge.capture.write_bytes(header)
            with self.connections[port].capture.open("ab") as out:
                out.write(record)
        for bridge in self.connections.values():
            bridge.pump()

    def close(self):
        for bridge in self.connections.values():
            bridge.upstream.close()


class Client:
    """TCP client on pg2 in table 101. Return packets use pg1 in table 0."""

    def __init__(self, bridge, port, sport):
        self.bridge = bridge
        self.port = port
        self.sport = sport
        self.worker = bridge.worker
        self.capture = Capture(bridge.cli, "pg1", bridge.root / f"reply-{sport}.pcap")
        self.seq = 100
        self.ack = 0
        self.data = bytearray()
        self.closed = False

    def send(self, flags, data=b""):
        packets = []
        for i in range(0, max(len(data), 1), 1200):
            chunk = data[i : i + 1200]
            tcp = TCP(
                sport=self.sport,
                dport=self.port,
                flags=flags,
                seq=self.seq,
                ack=self.ack,
                window=65535,
            )
            packets.append(IP(src="203.0.113.2", dst=TARGET) / tcp / chunk)
            self.seq += len(chunk) + int("S" in flags) + int("F" in flags)
        path = self.bridge.root / "client.pcap"
        wrpcap(str(path), packets)
        cli = self.bridge.cli
        cli(
            f"packet-generator new {{ name client limit {len(packets)} worker {self.worker} "
            f"node ip4-input interface pg2 pcap {path} }}"
        )
        cli("packet-generator enable-stream client")
        time.sleep(0.01)
        cli("packet-generator delete client")

    def receive(self):
        previous = self.ack
        for packet, _, _ in self.capture.packets():
            ip, tcp = packet[IP], packet[TCP]
            assert ip.src == TARGET and ip.dst == "203.0.113.2"
            assert tcp.sport == self.port and tcp.dport == self.sport
            if tcp.flags.R:
                self.closed = "reset"
                return
            if tcp.flags.S:
                assert tcp.flags.A and tcp.ack == 101
                self.ack = (tcp.seq + 1) & 0xFFFFFFFF
            elif tcp.seq == self.ack:
                n = ip.len - 4 * (ip.ihl + tcp.dataofs)
                self.data.extend(bytes(tcp.payload)[:n])
                self.ack = (self.ack + n + int(tcp.flags.F)) & 0xFFFFFFFF
                if tcp.flags.F:
                    self.closed = "fin"
        if self.ack != previous:
            self.send("FA" if self.closed else "A")

    def until(self, condition, timeout=10):
        deadline = time.monotonic() + timeout
        while not condition():
            self.bridge.pump()
            self.receive()
            if time.monotonic() > deadline:
                raise AssertionError((self.seq, len(self.data), self.closed))
            time.sleep(0.002)


def exchange(api, bridge, echo, case, busy=None):
    cli = bridge.cli
    port = echo.getsockname()[1]
    sport = {"upload": 4000, "reject": 4000, "redial": 4001, "cancel": 4002}[case]
    client = Client(bridge, port, sport)
    if case == "cancel":
        client.worker = 0
    client.send("S")
    client.until(lambda: client.ack)
    client.send("PA", FIRST)
    if case == "reject":
        client.until(lambda: client.closed)
        assert client.closed == "reset"
        assert not client.data and not select.select([echo], [], [], 0)[0]
    else:
        client.until(lambda: select.select([echo], [], [], 0)[0])
        with echo.accept()[0] as target:
            target.settimeout(3)
            assert f"target {TARGET}:{port}" in cli("show mihomo session")

            def receive(size):
                received = bytearray()
                while len(received) < size:
                    client.until(lambda: select.select([target], [], [], 0)[0])
                    chunk = target.recv(size - len(received))
                    assert chunk
                    received.extend(chunk)
                return received

            assert receive(len(FIRST)) == FIRST
            data = FIRST
            if case == "upload":
                update(api, busy, active=True)
                # Stay within the TCP window but exceed the XHTTP POST limit.
                for pos in range(0, len(BODY), 48000):
                    batch = BODY[pos : pos + 48000]
                    client.send("PA", batch)
                    assert receive(len(batch)) == batch
                data += BODY
            target.sendall(data[:1])
            client.until(lambda: client.data)
            target.sendall(data[1:])
            client.until(lambda: len(client.data) >= len(data))
            assert client.data == data
            if case == "cancel":
                client.send("RA")
                client.closed = "cancel"
        client.until(lambda: client.closed)
        assert client.closed == ("cancel" if case == "cancel" else "fin")
    cli("packet-generator capture pg1 disable")
    client.until(
        lambda: not list(api.sfdp_session_dump())
        and not re.search(r"pairs [1-9]", cli("show mihomo session"))
    )
    print("flow", port, len(client.data), client.closed, flush=True)


def check_stats(stats, bridge, reject):
    owner = stats.owner
    count = 1 if reject else 3
    size = len(FIRST) * count
    if not reject:
        size += len(BODY)
        assert stats.values("blocked")[owner] > 0
    opens = [0] * owner + [count]
    if owner and not reject:
        # The final client enters on worker 0. PG supplies SYN-ACK on
        # worker 1, so the GET callback and close run on VLIB thread 2.
        opens = [0, 1, 2]
    expected = {
        "opened": opens,
        "closed": [0] * owner + [count],
        "errors": [0] * owner + [int(reject)],
        "tx-bytes": [0] * owner + [size],
        "rx-bytes": [0] * owner + [0 if reject else size],
    }
    for name, values in expected.items():
        rows = stats.segment[f"/mihomo/vless/{name}"]
        assert rows == [[v] for v in values], (name, rows, values)
    parents = len(bridge.connections)
    assert parents == (2 if owner and not reject else 1)
    stats.check_owner(streams=0, reused=count - parents)
    print(
        expected,
        "parents",
        parents,
        "reused",
        stats.values("reused"),
        "blocked",
        stats.values("blocked"),
        flush=True,
    )


def drain(bridge, stats, *, concurrent_dials=1):
    cli = bridge.cli
    deadline = time.monotonic() + 20
    while True:
        bridge.pump()
        if stats.drained():
            sessions = cli("show session verbose")
            rows = [
                s
                for s in sessions.splitlines()
                if s.startswith("[") and "LISTEN" not in s
            ]
            # HTTP flushes postponed half-opens at the next dial. Each
            # simultaneous cold connect can leave one CLOSED entry.
            fifos = re.findall(
                r"active fifos: (\d+)", cli("show segment-manager segments")
            )
            if (
                len(rows) <= concurrent_dials
                and all("[H] half-open" in s and "CLOSED" in s for s in rows)
                and fifos
                and not any(map(int, fifos))
            ):
                break
        assert time.monotonic() < deadline, cli("show session verbose")
        time.sleep(0.02)
    peer.check_ports(cli)
    status = cli("show mihomo session")
    counts = re.findall(r"accepted (\d+) released (\d+)", status)
    assert counts and all(a == b for a, b in counts), status
    assert "outbound local refs 0" in cli("show mihomo flows")
    print("released", counts, "active FIFOs", fifos)


def check_trace(trace, port, reject):
    log = trace.read_text()
    if reject:
        assert "invalid request user id" in log and "accepted tcp:" not in log, trace
        return
    assert log.count(f"accepted tcp:{TARGET}:{port} [echo]") == 3, trace
    assert "read RST_STREAM" in log, trace
    headers = re.findall(r'decoded hpack field .*?"([^"]+)" = "([^"]+)"', log)
    paths = [value for name, value in headers if name == ":path"]
    methods = [value for name, value in headers if name == ":method"]
    assert methods[0] == "GET"
    assert methods.count("GET") == 3 and len(methods) == len(paths)
    lengths = [int(value) for name, value in headers if name == "content-length"]
    assert len(lengths) == methods.count("POST") and max(lengths) == 32768
    assert sum(lengths) == 3 * (26 + len(FIRST)) + len(BODY), lengths
    sessions = set()
    for method, path in zip(methods, paths):
        if method == "GET":
            base, _, query = path.partition("?")
            assert re.fullmatch(r"/lab/[a-f0-9-]{36}", base) and base not in sessions
            assert query == ("rev=2" if sessions else ""), path
            sessions.add(base)
            sequence = 0
        else:
            assert method == "POST" and path == f"{base}/{sequence}" + (
                "?" + query if query else ""
            )
            sequence += 1
    print("H2 POST lengths", lengths)


def exercise(api, root, worker, echo, upstream, daemon, log, reject):
    def cli(command):
        reply = api.cli_inband(cmd=command)
        assert reply.retval == 0, (command, reply)
        return reply.reply

    cli("session enable")
    user = UUID(int=USER.int ^ 1) if reject else USER
    with policy(api, cli, root, daemon, log, user) as busy:
        verify(api, "/lab", user)
        for i, network in enumerate(("192.0.2", "203.0.113", "203.0.113")):
            cli(f"create packet-generator interface pg{i}")
            if i == 2:
                cli("set int ip table pg2 101")
            cli(f"set int ip address pg{i} {network}.1/24")
            cli(f"set int state pg{i} up")
            cli(f"set ip neighbor pg{i} {network}.2 02:00:00:00:02:02 static")
        bridge = Bridges(root, cli, worker, upstream)
        stats = peer.Counters(root, worker)
        try:
            exchange(api, bridge, echo, "reject" if reject else "upload", busy)
            if not reject:
                update(api, busy, active=False)
                exchange(api, bridge, echo, "redial")
                stats.check_owner(parents=1, streams=0, reused=1, peak_streams=2)
                exchange(api, bridge, echo, "cancel")
            check_stats(stats, bridge, reject)
            drain(bridge, stats)
            cli("set int ip address pg2 203.0.113.1/24 del")
            cli("set int ip table pg2 0")
        except Exception:
            for cmd in ("show mihomo session", "show session verbose", "show errors"):
                print(cli(cmd))
            raise
        finally:
            stats.segment.disconnect()
            bridge.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("xray", type=Path)
    parser.add_argument("work", type=Path)
    parser.add_argument("--mihomod", type=Path)
    parser.add_argument("--workers", type=int, choices=(0, 2))
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    os.environ["TMPDIR"] = str(work)
    os.environ.setdefault("GOMODCACHE", str(work / "mod"))
    binary = work / "xray"
    subprocess.run(
        ["go", "build", "-mod=readonly", "-o", binary, "./main"],
        cwd=args.xray,
        env=dict(os.environ, GOCACHE=str(work / "cache"), CGO_ENABLED="0"),
        check=True,
    )
    for workers in [args.workers] if args.workers is not None else [0, 2]:
        for case in ["daemon"] if args.mihomod else ["echo", "reject"]:
            trace = work / f"{case}-{workers}.log"
            print(case, workers, trace, flush=True)
            with tempfile.TemporaryDirectory(dir=work) as tmp:
                root = Path(tmp)
                with endpoint(root, binary, trace) as (echo, upstream), instance(
                    args.build.resolve(), root, workers
                ) as api:
                    port = echo.getsockname()[1]
                    exercise(
                        api,
                        root,
                        int(bool(workers)),
                        echo,
                        upstream,
                        args.mihomod,
                        work / f"mihomod-{workers}.log",
                        case == "reject",
                    )
                check_trace(trace, port, case == "reject")


if __name__ == "__main__":
    main()
