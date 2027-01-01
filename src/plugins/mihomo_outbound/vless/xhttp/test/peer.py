#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline PG peer. Build vpp, dpdk_plugin, http_plugin, tlspicotls_plugin,
mihomo_outbound_plugin and mihomo_xhttp_unittest_plugin. Run with Scapy,
libnghttp2 and PYTHONPATH=src/vpp-api/python:<scapy-dir>:
python3 src/plugins/mihomo_outbound/vless/xhttp/test/peer.py build-root/build-m151
"""

import argparse
import ctypes as ct
import os
from pathlib import Path
import re
import ssl
from struct import pack, unpack_from, iter_unpack
import subprocess
import tempfile
import time

from scapy.all import IP, TCP, Ether, rdpcap, wrpcap
from vpp_papi import VPPApiClient
from vpp_papi.vpp_stats import VPPStats


class Header(ct.Structure):
    _fields_ = [
        ("name", ct.c_void_p),
        ("value", ct.c_void_p),
        ("namelen", ct.c_size_t),
        ("valuelen", ct.c_size_t),
        ("flags", ct.c_uint8),
    ]


class Decoder:
    """Use the system HPACK decoder without network dependencies."""

    lib = ct.CDLL("libnghttp2.so.14")

    def __init__(self):
        self.ctx = ct.c_void_p()
        assert self.lib.nghttp2_hd_inflate_new(ct.byref(self.ctx)) == 0

    def __del__(self):
        self.lib.nghttp2_hd_inflate_del(self.ctx)

    def decode(self, block):
        fields = {}
        while True:
            header, flags = Header(), ct.c_int()
            n = self.lib.nghttp2_hd_inflate_hd2(
                self.ctx, ct.byref(header), ct.byref(flags), block, len(block), 1
            )
            assert n >= 0, n
            block = block[n:]
            if flags.value & 2:
                name = ct.string_at(header.name, header.namelen)
                fields[name] = ct.string_at(header.value, header.valuelen)
            if flags.value & 1:
                break
            assert n or flags.value & 2
        assert not block
        self.lib.nghttp2_hd_inflate_end_headers(self.ctx)
        return fields


def frame(kind, flags=0, stream=0, payload=b""):
    return len(payload).to_bytes(3, "big") + pack("!BBI", kind, flags, stream) + payload


def pattern(n):
    return (bytes(range(251)) * (1 + n // 251))[:n]


class Peer:
    def __init__(self, root, mode, cli, worker):
        self.root = root
        self.mode = mode
        self.cli = cli
        self.worker = worker
        self.capture = root / "tx.pcap"
        self.offset = 24
        self.seq = 100
        self.ack = None
        self.buf = b""
        self.preface = False
        self.decoder = Decoder()
        self.gets = {}
        self.posts = {}
        self.uploads = {}
        self.sequences = {}
        self.limit = 65535
        self.window = 65535
        self.chunks = 0
        self.updates = 0
        self.alert = False
        self.sni = []
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(root / "cert.pem", root / "key.pem")
        ctx.set_servername_callback(lambda obj, name, context: self.sni.append(name))
        if mode not in ("alpn", "pressure"):
            ctx.set_alpn_protocols(["h2"])
        self.rx, self.tx = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = ctx.wrap_bio(self.rx, self.tx, server_side=True)
        self.handshake = False
        self.held = False

    def segment(self, flags, data=b""):
        pkt = IP(src="192.0.2.2", dst="192.0.2.1") / TCP(
            sport=443, dport=self.port, seq=self.seq, ack=self.ack,
            flags=flags, window=65535
        ) / data
        self.seq += len(data) + int("S" in flags) + int("F" in flags)
        return pkt

    def send(self, packets):
        path = self.root / "rx.pcap"
        wrpcap(str(path), packets)
        self.cli(
            f"packet-generator new {{ name reply limit {len(packets)} worker {self.worker} "
            f"node ip4-input interface pg0 pcap {path} }}"
        )
        self.cli("packet-generator enable-stream reply")
        time.sleep(0.005)
        self.cli("packet-generator delete reply")

    def pump(self):
        data = self.capture.read_bytes() if self.capture.exists() else b""
        ack = False
        fin = False
        while self.offset + 16 <= len(data):
            size = unpack_from("<I", data, self.offset + 8)[0]
            end = self.offset + 16 + size
            if end > len(data):
                break
            packet = Ether(data[self.offset + 16:end])
            self.offset = end
            if TCP not in packet:
                continue
            t = packet[TCP]
            if t.flags.S:
                assert self.ack is None, "unexpected second connection"
                self.ack = (t.seq + 1) & 0xFFFFFFFF
                self.port = t.sport
                if self.mode == "refused":
                    rst = self.segment("RA")
                    self.send([rst, rst.copy()])
                elif self.mode == "duplicate":
                    # Drop an ACK without SYN, then accept exactly one SYN-ACK.
                    self.send([self.segment("A")])
                    syn_ack = self.segment("SA")
                    self.send([syn_ack, syn_ack.copy()])
                else:
                    self.send([self.segment("SA")])
                continue
            payload = bytes(t.payload)[:packet[IP].len - 4 * (packet[IP].ihl + t.dataofs)]
            if payload or t.flags.F:
                ack = True
                if t.seq != self.ack:
                    continue
                self.ack = (self.ack + len(payload) + int(t.flags.F)) & 0xFFFFFFFF
                fin |= bool(t.flags.F)
                if payload and not self.alert and self.mode != "stall":
                    self.rx.write(payload)
                    self.process()
        packets = []
        if self.mode == "pressure" and self.tx.pending and not self.handshake and not self.held:
            owner = 2 if self.worker else 0
            held = self.cli(f"test mihomo xhttp pressure {owner}")
            assert re.search(r"held [1-9]", held), held
            self.held = True
        while self.tx.pending:
            packets.append(self.segment("PA", self.tx.read(1200)))
        if fin:
            packets.append(self.segment("FA"))
        elif ack and not packets:
            packets.append(self.segment("A"))
        if packets:
            self.send(packets)

    def process(self):
        try:
            if not self.handshake:
                self.tls.do_handshake()
                self.handshake = True
                if self.mode not in ("alpn", "pressure", "settings"):
                    assert self.tls.selected_alpn_protocol() == "h2"
                    slots = 2 if self.mode == "quota" else 5
                    self.tls.write(frame(4, payload=pack("!HIHI", 3, slots, 4, 8192)))
            while True:
                chunk = self.tls.read()
                if not chunk:
                    break
                self.buf += chunk
                if not self.preface:
                    if len(self.buf) < 24:
                        continue
                    assert self.buf[:24] == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
                    self.preface = True
                    self.buf = self.buf[24:]
                while len(self.buf) >= 9:
                    size = int.from_bytes(self.buf[:3], "big")
                    if len(self.buf) < 9 + size:
                        break
                    kind, flags, stream = unpack_from("!BBI", self.buf, 3)
                    body = self.buf[9:9 + size]
                    self.buf = self.buf[9 + size:]
                    self.on_frame(kind, flags, stream, body)
        except ssl.SSLWantReadError:
            pass
        except ssl.SSLError as e:
            assert self.mode in ("name", "chain"), e
            self.alert = True

    def on_frame(self, kind, flags, stream, data):
        if self.mode == "settings":
            # Complete TLS and consume the preface without sending SETTINGS.
            assert kind != 1
            return
        if kind == 4 and not flags:
            for code, value in iter_unpack("!HI", data):
                if code == 4:
                    self.limit = value
            self.tls.write(frame(4, 1))
        elif kind == 8:
            credit = int.from_bytes(data, "big")
            if not stream:
                self.window += credit
            elif stream in self.gets:
                self.gets[stream][1] += credit
                self.updates += 1
        elif kind == 1:
            assert flags & 4
            h = self.decoder.decode(data)
            assert h[b":authority"] == b"test.example"
            assert h[b":scheme"] == b"https"
            path, _, query = h[b":path"].partition(b"?")
            assert query == (b"ed=2048" if self.mode == "post-status" else b"")
            assert re.fullmatch(
                rb"/lab/[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}(/\d+)?",
                path,
            ), h
            prefix = b"https://test.example/lab/?x_padding="
            assert h[b"referer"].startswith(prefix)
            assert re.fullmatch(b"X{100,1000}", h[b"referer"][len(prefix):])
            if h[b":method"] == b"GET":
                assert flags & 1 and path not in self.uploads
                self.gets[stream] = [path, self.limit, 0]
                self.uploads[path] = b""
                self.sequences[path] = 0
                if self.mode == "status":
                    self.tls.write(frame(1, 5, stream, b"\x8d"))
                elif self.mode in ("reset", "duplicate"):
                    self.tls.write(frame(3, 0, stream, pack("!I", 8)))
                elif self.mode != "timeout":
                    self.tls.write(frame(1, 4, stream, b"\x88"))
            else:
                assert h[b":method"] == b"POST"
                base, seq = path.rsplit(b"/", 1)
                assert int(seq) == self.sequences[base]
                self.sequences[base] += 1
                n = int(h[b"content-length"])
                assert 0 < n <= 32768
                self.posts[stream] = [base, n]
        elif kind == 0:
            base, left = self.posts[stream]
            assert len(data) <= left
            self.posts[stream][1] -= len(data)
            self.uploads[base] += data
            self.chunks += 1
            if data:
                credit = pack("!I", len(data))
                self.tls.write(frame(8, payload=credit) + frame(8, 0, stream, credit))
            if flags & 1:
                assert left == len(data)
                del self.posts[stream]
                if self.mode == "post-timeout":
                    return
                status = b"\x8d" if self.mode == "post-status" else b"\x88"
                if self.mode == "ok" and self.sequences[base] == 2:
                    self.tls.write(frame(1, 4, stream, status) + frame(0, 1, stream, b"ok"))
                else:
                    self.tls.write(frame(1, 5, stream, status))
        elif kind == 7:
            assert int.from_bytes(data[4:8], "big") == 0, data

    def until(self, check, timeout=5):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.pump()
            if check():
                return
            time.sleep(0.002)
        raise AssertionError((self.mode, self.cli("test mihomo xhttp result"),
                              self.cli("show session verbose"), self.cli("show errors")))

    def download(self, stream, total):
        state = self.gets[stream]
        data = pattern(total)
        while state[2] < total:
            n = min(8192, total - state[2], self.window, state[1])
            if not n:
                return False
            pos = state[2]
            state[1] -= n
            self.window -= n
            state[2] += n
            self.tls.write(frame(0, int(state[2] == total), stream, data[pos:pos+n]))
            if self.tx.pending >= 16000:
                return False
        return True


def reset_at_deadline(peer, started):
    # Capture the first SYN for every dial. Race duplicated RSTs with the
    # SYN timer, allowing either side to win for the two middle groups.
    syns = {p[TCP].sport: p[TCP].seq for p in rdpcap(str(peer.capture))
            if TCP in p and p[TCP].flags.S}
    assert len(syns) == 64, syns
    resets = [
        IP(src="192.0.2.2", dst="192.0.2.1") /
        TCP(sport=443, dport=port, seq=100, ack=(seq + 1) & 0xFFFFFFFF, flags="RA")
        for port, seq in syns.items()
    ]
    for i, delay in enumerate((14.5, 14.98, 14.995, 15.5)):
        time.sleep(max(0, started + delay - time.monotonic()))
        peer.send(resets[16*i:16*(i+1)] * 2)
    peer.cli("packet-generator capture pg0 disable")
    return resets


class Counters:
    """Each XHTTP counter has one transport slot per VLIB thread."""

    def __init__(self, root, worker):
        self.segment = VPPStats(socketname=str(root / "stats.sock"))
        self.owner = 2 if worker else 0

    def values(self, name):
        rows = self.segment[f"/mihomo/xhttp/{name}"]
        assert len(rows) == self.owner + 1 and all(len(row) == 1 for row in rows), rows
        return [row[0] for row in rows]

    def check_owner(self, **expected):
        for name, value in expected.items():
            rows = self.values(name)
            assert rows == [0] * self.owner + [value], (name, rows, value)

    def drained(self):
        return not any(self.values("parents")) and not any(self.values("streams"))

    def check_capacity(self):
        assert self.values("max_parents") == [8] * (self.owner + 1)
        assert self.values("max_streams") == [128] * (self.owner + 1)


def exercise(api, root, mode, worker, stats):
    def cli(command):
        result = api.cli_inband(cmd=command)
        assert result.retval == 0, (command, result)
        return result.reply

    cli("session enable")
    cli("create packet-generator interface pg0")
    cli("set int ip address pg0 192.0.2.1/24")
    cli("set int state pg0 up")
    cli("set ip neighbor pg0 192.0.2.2 02:00:00:00:02:02 static")
    check_ports(cli)

    def result():
        return cli("test mihomo xhttp result")

    if mode in ("burst", "boundary"):
        resets = []
        if mode == "boundary":
            peer = Peer(root, mode, cli, worker)
            peer.capture = root / "syns.pcap"
            cli(f"packet-generator capture pg0 pcap {peer.capture}")
        # Submit more than one owner-node batch without answering SYNs.
        commands = root / "burst.cli"
        command = "test mihomo xhttp open 192.0.2.2 443 test.example /lab 0"
        commands.write_text((command + "\n") * 64)
        cli(f"exec {commands}")
        started = time.monotonic()
        overflow = api.cli_inband(cmd=command)
        assert overflow.retval and "open failed" in overflow.reply, overflow
        time.sleep(1)
        runtime = cli("show runtime")
        print("\n".join(line for line in runtime.splitlines() if "mihomo-xhttp" in line))
        assert "mihomo-xhttp-manager" in runtime and "mihomo-xhttp-owner" in runtime
        assert "mihomo-xhttp-timer" not in runtime
        if mode == "boundary":
            resets = reset_at_deadline(peer, started)
        deadline = started + 18
        while True:
            report = result()
            failed = report.count("event 4 ")
            timed_out = report.count("event 5 ")
            if failed + timed_out == 64:
                break
            assert time.monotonic() < deadline, report
            time.sleep(.1)
        assert (failed and timed_out) if resets else timed_out == 64, report
        stats.check_capacity()
        assert sum(stats.values("failed")) == failed
        assert sum(stats.values("timed_out")) == timed_out
        assert stats.values("allocation_failures") == [1] + [0] * stats.owner
        assert stats.drained()
        time.sleep(1.3 if resets else .5)
        sessions = cli("show session verbose")
        assert not re.search(r"^\[", sessions, re.M), sessions
        check_ports(cli)
        cli("clear runtime")
        time.sleep(.35)
        runtime = cli("show runtime")
        assert "mihomo-xhttp" not in runtime, runtime
        print(mode, failed, "failed", timed_out, "timeouts, overflow rejected, idle nodes stopped", sessions)
        # A timed-out slot must accept a new connection in the same instance.
        peer = Peer(root, "reset", cli, worker)
        cli(f"packet-generator capture pg0 pcap {peer.capture}")
        cli(command)
        if resets:
            peer.send(resets)  # Delayed duplicates after the slot has been reused.
        owner = 2 if worker else 0

        peer.until(lambda: f"id 64 owner {owner} event 4 " in result())
        assert len(peer.gets) == 1
        drain(peer, cli, result, stats)
        return

    peer = Peer(root, mode, cli, worker)
    cli(f"packet-generator capture pg0 pcap {peer.capture}")
    host = "other.example" if mode == "name" else "test.example"
    size = {"ok": 100003, "post-timeout": 17}.get(mode, 0)
    command = f"test mihomo xhttp open 192.0.2.2 443 {host} /lab {size}"
    owner = 2 if worker else 0

    assert not re.search(r"^\[", cli("show session verbose"), re.M)
    started = time.monotonic()
    cli(command + {"ok": " pause", "cancel": " cancel"}.get(mode, ""))
    stats.check_capacity()
    if mode == "cancel":
        # Close inline from READY. A subsequent dial must reuse the freed
        # slots without delivering another callback for this cookie.
        peer.until(lambda: "event 0 " in result() and stats.drained())
        stats.check_owner(peak_parents=1, peak_streams=2, failed=0, timed_out=0)
    elif mode == "reuse":
        # Exceed the 64 local slots to exercise repeated release and reuse.
        attempts = 65
        for i in range(attempts):
            if i:
                cli(command + f" on {owner}")
            peer.until(lambda: len(peer.gets) == i + 1)
            stream = max(peer.gets)
            peer.until(lambda: peer.download(stream, 1234))
            peer.until(lambda: result().count("event 3 ") == i + 1)
        report = result()
        assert report.count("received 1234 errors 0") == attempts, report
        stats.check_owner(parents=1, streams=0, peak_parents=1, peak_streams=2, reused=attempts - 1)
        peer.until(stats.drained, 18)
    elif mode == "ok":
        peer.until(lambda: len(peer.gets) == 1)
        stats.check_owner(parents=1, streams=2, peak_streams=2)
        cli(command + f" on {owner}")
        peer.until(lambda: len(peer.gets) == 2 and not peer.posts and
                   all(len(v) == size for v in peer.uploads.values()), 10)
        assert all(v == pattern(size) for v in peer.uploads.values())
        assert list(peer.sequences.values()) == [4, 4]
        first, second = peer.gets
        peer.until(lambda: peer.download(first, 160000) or not peer.gets[first][1])
        peer.until(lambda: peer.download(second, 1234))
        peer.until(lambda: "received 1234 errors 0" in result())
        assert "received 0 errors 0" in result()
        cli("test mihomo xhttp resume 0")
        peer.until(lambda: peer.download(first, 160000))
        peer.until(lambda: result().count("event 3") == 2)
        report = result()
        assert "received 160000 errors 0" in report, report
        assert report.count(f"owner {owner} ") == 2, report
        stats.check_owner(parents=1, streams=0, peak_parents=1, peak_streams=4, reused=1)
        assert peer.updates and peer.chunks >= 26
        for name in ("blocked", "peak_rx_fifo", "peak_tx_fifo"):
            rows = stats.values(name)
            assert rows[owner] > 0 and not any(rows[:owner]), (name, rows)
            if name != "blocked":
                assert rows[owner] <= 65536, rows
        print(report, "data frames", peer.chunks, "window updates", peer.updates)
        peer.until(stats.drained, 18)
    else:
        timeout = {"timeout": 15, "stall": 15, "settings": 15, "post-timeout": 15, "idle": 60}.get(mode)
        event = 5 if timeout else 4
        peer.until(lambda: f"event {event} " in result(), timeout + 3 if timeout else 5)
        assert sum(stats.values("timed_out" if timeout else "failed")) == 1
        if timeout:
            assert timeout - .1 <= time.monotonic() - started < timeout + 3
        if mode == "post-timeout":
            assert list(peer.uploads.values()) == [pattern(17)]
        if mode in ("alpn", "chain", "name"):
            assert not peer.preface and not peer.buf
        if mode in ("alpn", "pressure"):
            peer.until(lambda: peer.handshake)
            assert peer.tls.selected_alpn_protocol() is None
            if mode == "pressure":
                assert peer.held and not peer.preface and not peer.buf
                cli("test mihomo xhttp release")
        if mode == "settings":
            assert peer.preface and peer.tls.selected_alpn_protocol() == "h2"
        if mode == "quota":
            assert peer.preface and not peer.gets
        if mode in ("timeout", "status", "reset", "duplicate", "idle", "post-timeout"):
            assert len(peer.gets) == 1
    assert peer.sni == ([] if mode in ("stall", "refused") else [host]), peer.sni
    if mode in ("ok", "pressure", "cancel"):
        # HTTP flushes postponed half-open cleanups on the next dial.
        # Reconnect in this instance and require bounded deferred state.
        drain(peer, cli, result, stats)
        cli("packet-generator capture pg0 disable")
        peer = Peer(root, "post-status", cli, worker)
        peer.capture = root / "again.pcap"
        cli(f"packet-generator capture pg0 pcap {peer.capture}")
        cli("test mihomo xhttp open 192.0.2.2 443 test.example lab?ed=2048 17")
        expected = 2 if mode == "ok" else 1
        peer.until(lambda: re.search(rf"id {expected} owner \d+ event 4 ", result()))
        assert list(peer.uploads.values()) == [pattern(17)]
    drain(peer, cli, result, stats)
    if mode == "cancel":
        assert f"id 0 owner {owner} event 0 sent 0 received 0 errors 0" in result()
        stats.check_owner(peak_parents=1, peak_streams=2, failed=1)


def check_ports(cli):
    transport = cli("show session transport")
    assert "lcl ports alloced: 0" in transport, transport
    assert "lcl_endpts_cleanup_pending: 0" in transport, transport


def drain(peer, cli, result, stats):
    for _ in range(190):
        peer.pump()
        time.sleep(.01)
    sessions = cli("show session verbose")
    check_ports(cli)
    segments = cli("show segment-manager segments")
    counts = re.findall(r"active fifos: (\d+)", segments)
    assert counts and all(int(n) == 0 for n in counts), segments
    print(peer.mode, result(), sessions, "active fifos", counts)
    assert stats.drained()
    if peer.mode in ("alpn", "name", "chain"):
        assert not peer.preface and not peer.buf and "sent 0 received 0" in result()
    rows = [line for line in sessions.splitlines() if line.startswith("[")]
    assert len(rows) <= 1 and all("[H] half-open" in line and "CLOSED" in line for line in rows), rows


def run(build, mode, worker):
    plugins = next(build.glob("lib*/**/vpp_plugins/mihomo_outbound_plugin.so")).parent
    with tempfile.TemporaryDirectory(dir=build, prefix="xh-") as tmp:
        root = Path(tmp)
        for stem in ("cert", "other"):
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(root / ("key.pem" if stem == "cert" else "other.key")),
                "-out", str(root / f"{stem}.pem"), "-days", "1", "-subj", f"/CN={stem}",
                "-addext", "subjectAltName=DNS:test.example",
            ], check=True, stderr=subprocess.DEVNULL)
        ca = root / ("other.pem" if mode == "chain" else "cert.pem")
        sock = root / "api.sock"
        config = f"""
unix {{ nodaemon runtime-dir {root} }}
api-segment {{ prefix {root.name} }}
socksvr {{ socket-name {sock} }}
statseg {{ socket-name {root}/stats.sock }}
buffers {{ page-size 4K }}
plugins {{ path {plugins} plugin default {{ disable }}
          plugin dpdk_plugin.so {{ enable }} plugin http_plugin.so {{ enable }}
          plugin tlspicotls_plugin.so {{ enable }} plugin mihomo_outbound_plugin.so {{ enable }}
          plugin mihomo_xhttp_unittest_plugin.so {{ enable }} }}
dpdk {{ no-pci no-vmbus no-hugetlb file-prefix {root.name} }}
tls {{ ca-cert-path {ca} }}
tcp {{ timewait-time 1 }}
"""
        if worker:
            main, first, second = sorted(os.sched_getaffinity(0))[:3]
            config += f"cpu {{ main-core {main} corelist-workers {first},{second} }}"
        with subprocess.Popen([build / "bin/vpp", *config.split()], cwd=root) as proc:
            try:
                deadline = time.monotonic() + 10
                while not sock.exists():
                    assert proc.poll() is None and time.monotonic() < deadline
                    time.sleep(0.05)
                files = (build / "CMakeFiles").rglob("*.api.json")
                client = VPPApiClient(apifiles=[str(f) for f in files], server_address=str(sock))
                client.connect("xhttp-test")
                stats = Counters(root, worker)
                try:
                    exercise(client.api, root, mode, worker, stats)
                finally:
                    stats.segment.disconnect()
                    client.disconnect()
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    modes = [
        "ok", "reuse", "name", "chain", "alpn", "quota", "status", "reset", "refused",
        "timeout", "stall", "settings", "burst", "boundary", "post-timeout", "idle",
        "pressure", "duplicate", "cancel",
    ]
    parser.add_argument("--case", choices=modes)
    parser.add_argument("--workers", type=int, choices=[0, 2], default=0)
    args = parser.parse_args()
    for case in [args.case] if args.case else modes:
        run(args.build.resolve(), case, int(args.workers > 0))
