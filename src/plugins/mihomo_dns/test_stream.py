#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline Session upstream tests. Requires Scapy, h2, aioquic and VPP PAPI."""

import argparse
import os
from pathlib import Path
import ssl
from struct import pack, unpack_from
import subprocess
import tempfile
import time

from scapy.all import IP, TCP, UDP, Ether, wrpcap
from vpp_papi import VPPApiClient

MODES = ("fallback", "tcp", "dot", "doh", "doq", "doh3")
HOST = "test.example"
SERVER = "192.0.2.2"
CLIENT = "192.0.2.1"
MIME = b"application/dns-message"


class Peer:
    def __init__(self, root, mode, cli, worker):
        self.root = root
        self.mode = mode
        self.worker = worker
        self.cli = cli
        self.offset = 24
        self.capture = root / "tx.pcap"
        self.seq = 100
        self.ack = None
        self.ready = False
        self.sni = []
        self.buf = b""
        self.queries = []
        self.malformed = False
        self.requests = {}
        self.quic = None
        self.port = (53, 53, 853, 443, 853, 443)[MODES.index(mode)]
        self.rx, self.tx = ssl.MemoryBIO(), ssl.MemoryBIO()
        if mode in ("dot", "doh"):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(root / "cert.pem", root / "key.pem")
            ctx.set_servername_callback(
                lambda obj, name, context: self.sni.append(name)
            )
            ctx.set_alpn_protocols(["dot" if mode == "dot" else "h2"])
            self.tls = ctx.wrap_bio(self.rx, self.tx, server_side=True)

    def send(self, packets):
        if not packets:
            return
        path = self.root / "rx.pcap"
        wrpcap(str(path), packets)
        self.cli(
            f"packet-generator new {{ name reply limit {len(packets)} worker {self.worker} "
            f"node ip4-input interface pg0 pcap {path} }}"
        )
        self.cli("packet-generator enable-stream reply")
        time.sleep(0.005)
        self.cli("packet-generator delete reply")

    def answer(self, query):
        assert query[2:12] == pack("!5H", 256, 1, 0, 0, 0)
        assert (
            query[12:]
            == (b"\x04node" if not self.queries else b"\x04host")
            + b"\x07example\0\0\1\0\1"
        )
        if self.mode in ("doh", "doh3", "doq"):
            assert query[:2] == bytes(2)
        self.queries.append(query)
        if self.malformed and self.mode == "doq":
            query = b"\x00\x01" + query[2:]
        answer = query[:2] + pack("!5H", 0x8180, 1, 1, 0, 1) + query[12:]
        answer += b"\xc0\x0c" + pack("!HHIH4B", 1, 1, 60, 4, 203, 0, 113, 7)
        # Force an answer larger than a traditional UDP datagram.
        return (
            answer + b"\0" + pack("!HHIH", 16, 1, 60, 512) + (b"\xff" + bytes(255)) * 2
        )

    def http(self, event):
        from h2.events import RequestReceived, DataReceived, StreamEnded
        from aioquic.h3.events import HeadersReceived, DataReceived as H3Data

        if isinstance(event, (RequestReceived, HeadersReceived)):
            headers = dict(event.headers)
            assert (
                headers[b":method"] == b"POST" and headers[b":path"] == b"/dns-query"
            ), headers
            assert headers[b":authority"] == HOST.encode(), headers
            assert headers[b"content-type"] == headers[b"accept"] == MIME
            self.requests[event.stream_id] = b""
        if isinstance(event, (DataReceived, H3Data)):
            self.requests[event.stream_id] += event.data
        if isinstance(event, StreamEnded) or (
            isinstance(event, H3Data) and event.stream_ended
        ):
            body = self.answer(self.requests.pop(event.stream_id))
            content_type = b"text/plain" if self.malformed else MIME
            fields = [
                (b":status", b"200"),
                (b"content-type", content_type),
                (b"age", b"15"),
                (b"content-length", str(len(body)).encode()),
            ]
            self.conn.send_headers(event.stream_id, fields)
            self.conn.send_data(event.stream_id, body, end_stream=True)

    def process(self, data):
        if self.mode in ("dot", "doh"):
            self.rx.write(data)
            try:
                if not self.ready:
                    self.tls.do_handshake()
                    self.ready = True
                    assert self.sni == [HOST]
                    if self.mode == "doh":
                        from h2.connection import H2Connection
                        from h2.config import H2Configuration

                        assert self.tls.selected_alpn_protocol() == "h2"
                        self.conn = H2Connection(
                            config=H2Configuration(client_side=False)
                        )
                        self.conn.initiate_connection()
                        self.tls.write(self.conn.data_to_send())
                while True:
                    plain = self.tls.read()
                    if not plain:
                        break
                    self.buf += plain
            except ssl.SSLWantReadError:
                pass
            except ssl.SSLError as exc:
                if "ALERT" not in str(exc):
                    raise
            if self.mode == "doh" and self.ready:
                for event in self.conn.receive_data(self.buf):
                    self.http(event)
                self.buf = b""
                out = self.conn.data_to_send()
                if out:
                    self.tls.write(out)
        else:
            self.buf += data
        if self.mode != "doh" and len(self.buf) >= 2:
            length = int.from_bytes(self.buf[:2], "big")
            if len(self.buf) >= 2 + length:
                body = self.answer(self.buf[2 : 2 + length])
                self.buf = self.buf[2 + length :]
                reply = pack("!H", len(body)) + body
                if self.mode == "dot":
                    self.tls.write(reply[:1])
                    self.tls.write(reply[1:])
                else:
                    self.tx.write(reply)

    def datagram(self, packet):
        u = packet[UDP]
        msg = bytes(u.payload)[: u.len - 8]
        assert u.dport == self.port
        if self.mode == "fallback":
            answer = msg[:2] + pack("!5H", 0x8380, 1, 0, 0, 0) + msg[12:]
            self.send(
                [IP(src=SERVER, dst=CLIENT) / UDP(sport=53, dport=u.sport) / answer]
            )
            return
        from aioquic.buffer import Buffer
        from aioquic.quic.packet import pull_quic_header
        from aioquic.quic.configuration import QuicConfiguration
        from aioquic.quic.connection import QuicConnection
        from aioquic.quic.events import StreamDataReceived, ConnectionTerminated
        from aioquic.h3.connection import H3Connection

        now = time.monotonic()
        if self.quic is None:
            header = pull_quic_header(Buffer(data=msg), host_cid_length=8)
            config = QuicConfiguration(
                is_client=False, alpn_protocols=["doq" if self.mode == "doq" else "h3"]
            )
            config.load_cert_chain(self.root / "cert.pem", self.root / "key.pem")
            self.quic = QuicConnection(
                configuration=config,
                original_destination_connection_id=header.destination_cid,
            )
            if self.mode == "doh3":
                self.conn = H3Connection(self.quic)
        self.quic.receive_datagram(msg, (CLIENT, u.sport), now)
        while (event := self.quic.next_event()) is not None:
            if isinstance(event, ConnectionTerminated):
                print(event)
            if self.mode == "doh3":
                for e in self.conn.handle_event(event):
                    self.http(e)
            elif isinstance(event, StreamDataReceived):
                self.buf += event.data
                if event.end_stream:
                    assert int.from_bytes(self.buf[:2], "big") == len(self.buf) - 2
                    assert self.buf[2:4] == bytes(2)
                    body = self.answer(self.buf[2:])
                    self.quic.send_stream_data(
                        event.stream_id, pack("!H", len(body)) + body, end_stream=True
                    )
                    self.buf = b""
        self.send(
            [
                IP(src=SERVER, dst=CLIENT) / UDP(sport=self.port, dport=u.sport) / data
                for data, addr in self.quic.datagrams_to_send(now)
            ]
        )

    def segment(self, flags, payload=b""):
        packet = (
            IP(src=SERVER, dst=CLIENT)
            / TCP(
                sport=self.port,
                dport=self.client_port,
                seq=self.seq,
                ack=self.ack,
                flags=flags,
                window=65535,
            )
            / payload
        )
        self.seq += len(payload) + int("S" in flags) + int("F" in flags)
        return packet

    def pump(self):
        data = self.capture.read_bytes() if self.capture.exists() else b""
        ack = False
        while self.offset + 16 <= len(data):
            size = unpack_from("<I", data, self.offset + 8)[0]
            end = self.offset + 16 + size
            if end > len(data):
                break
            packet = Ether(data[self.offset + 16 : end])
            self.offset = end
            if UDP in packet:
                self.datagram(packet)
                continue
            if TCP not in packet:
                continue
            t = packet[TCP]
            assert t.dport == self.port
            if t.flags.S:
                assert self.ack is None, "unexpected second TCP connection"
                self.client_port = t.sport
                self.ack = (t.seq + 1) & 0xFFFFFFFF
                self.send([self.segment("SA")])
                continue
            payload = bytes(t.payload)[
                : packet[IP].len - 4 * (packet[IP].ihl + t.dataofs)
            ]
            if payload and t.seq == self.ack:
                ack = True
                self.ack = (self.ack + len(payload)) & 0xFFFFFFFF
                self.process(payload)
        packets = []
        while self.tx.pending:
            packets.append(self.segment("PA", self.tx.read(1200)))
        if ack and not packets:
            packets.append(self.segment("A"))
        self.send(packets)


def exercise(api, root, mode, worker, fault):
    def cli(cmd):
        result = api.cli_inband(cmd=cmd)
        assert result.retval == 0, (cmd, result)
        return result.reply

    cli("session enable")
    cli("create packet-generator interface pg0")
    cli(f"set int ip address pg0 {CLIENT}/24")
    cli("set int state pg0 up")
    cli(f"set ip neighbor pg0 {SERVER} 02:00:00:00:02:02 static")
    peer = Peer(root, mode, cli, worker)
    cli(f"packet-generator capture pg0 pcap {peer.capture}")
    settings = dict(
        server=SERVER, transport=MODES.index(mode), capacity=4, timeout_ms=4000
    )
    if mode not in ("tcp", "fallback"):
        assert api.mihomo_dns_upstream(**settings).retval < 0
        settings["hostname"] = "wrong.example" if fault == "hostname" else HOST
    result = api.mihomo_dns_upstream(**settings)
    assert result.retval == 0, result
    peer.malformed = fault == "malformed"
    names = ["node.example"] if fault else ["node.example", "host.example"]
    for name in names:
        reply = api.mihomo_dns_resolve(name=name)
        assert reply.retval == 0 and reply.state == 1, reply
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        peer.pump()
        stats = api.mihomo_dns_stats()
        if not stats.pending:
            break
        time.sleep(0.005)
    print(mode, worker, fault, stats)
    if fault:
        assert (
            stats.resolved == stats.in_use == stats.pending == 0 and stats.failed == 1
        )
        assert len(peer.queries) == int(peer.malformed)
    else:
        if stats.resolved != 2:
            print(cli("show session verbose"), cli("show errors"))
        assert stats.resolved == stats.queries == len(peer.queries) == 2
        assert api.mihomo_dns_upstream(**settings).retval == 0
        for name in names:
            hit = api.mihomo_dns_resolve(name=name, lookup_only=True)
            assert hit.state == 2 and str(hit.address) == "203.0.113.7"
            if mode in ("doh", "doh3"):
                assert 40000 < hit.remaining_ms <= 45000, hit
        settings["timeout_ms"] = 100
        assert api.mihomo_dns_upstream(**settings).retval == 0
        assert api.mihomo_dns_resolve(name=names[0], lookup_only=True).state == 0
        assert api.mihomo_dns_resolve(name=names[0]).state == 1
        time.sleep(0.25)
        expired = api.mihomo_dns_stats()
        assert expired.in_use == expired.pending == 0 and expired.timeouts == 1, expired
        settings["timeout_ms"] = 4000
        assert api.mihomo_dns_upstream(**settings).retval == 0
        assert api.mihomo_dns_resolve(name=names[0]).state == 1
        time.sleep(0.02)
    assert api.mihomo_dns_config(enable=False).retval == 0
    time.sleep(0.1)
    assert "mihomo-dns" not in cli("show app")


def run(build, mode, worker, fault):
    plugins = next(build.glob("lib*/**/vpp_plugins/mihomo_dns_plugin.so")).parent
    with tempfile.TemporaryDirectory(dir=build, prefix="dns-") as tmp:
        root = Path(tmp)
        ca = root / "cert.pem"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(root / "key.pem"),
                "-out",
                str(ca),
                "-days",
                "1",
                "-subj",
                "/CN=test.example",
                "-addext",
                "subjectAltName=DNS:test.example",
            ],
            check=True,
            stderr=subprocess.DEVNULL,
        )
        if fault == "untrusted":
            ca = Path(ssl.get_default_verify_paths().cafile)
        sock = root / "api.sock"
        config = f"""
unix {{ nodaemon runtime-dir {root} }}
api-segment {{ prefix {root.name} }}
socksvr {{ socket-name {sock} }}
statseg {{ socket-name {root}/stats.sock }}
buffers {{ page-size 4K }}
plugins {{ path {plugins} plugin default {{ disable }}
          plugin dpdk_plugin.so {{ enable }} plugin http_plugin.so {{ enable }}
          plugin tlsopenssl_plugin.so {{ enable }} plugin mihomo_dns_plugin.so {{ enable }}
          plugin quic_plugin.so {{ enable }} plugin quic_quicly_plugin.so {{ enable }} }}
dpdk {{ no-pci no-vmbus no-hugetlb file-prefix {root.name} }}
tls {{ ca-cert-path {ca} }}
tcp {{ timewait-time 1 }}
"""
        if worker:
            main, first, second = sorted(os.sched_getaffinity(0))[:3]
            config += f"cpu {{ main-core {main} corelist-workers {first},{second} }}"
        env = dict(os.environ, SSL_CERT_FILE=str(ca))
        with subprocess.Popen(
            [build / "bin/vpp", *config.split()], cwd=root, env=env
        ) as proc:
            try:
                deadline = time.monotonic() + 10
                while not sock.exists():
                    assert proc.poll() is None and time.monotonic() < deadline
                    time.sleep(0.05)
                files = (build / "CMakeFiles").rglob("*.api.json")
                client = VPPApiClient(
                    apifiles=[str(f) for f in files], server_address=str(sock)
                )
                client.connect("dns-stream-test")
                try:
                    exercise(client.api, root, mode, worker, fault)
                finally:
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
    parser.add_argument("--case", choices=MODES)
    parser.add_argument("--workers", type=int, choices=[0, 2], default=0)
    args = parser.parse_args()
    for case in [args.case] if args.case else MODES:
        run(args.build.resolve(), case, int(args.workers > 0), None)
        if case not in ("tcp", "fallback"):
            for fault in ("hostname", "untrusted"):
                run(args.build.resolve(), case, int(args.workers > 0), fault)
        if case in ("doh", "doq", "doh3"):
            run(args.build.resolve(), case, int(args.workers > 0), "malformed")
