#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Isolated no-pci PG test. Build mihomo_session_unittest_plugin and run
with PYTHONPATH=src/vpp-api/python:src/plugins/mihomo:src/plugins/mihomo_session
and arguments BUILD [--workers 2]. Requires Scapy.
"""

from pathlib import Path
import re
import ssl
import tempfile
import time

from scapy.all import IP, TCP, rdpcap, wrpcap
from test_session import main, setup_policy


def hello():
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    wire = ssl.MemoryBIO()
    client = ctx.wrap_bio(ssl.MemoryBIO(), wire, server_hostname="Media.Example")
    try:
        client.do_handshake()
    except ssl.SSLWantReadError:
        pass
    data = wire.read()
    # Split the handshake inside SNI across TLS records.
    split = data.index(b"Media.Example") + 3
    parts = (data[5:split], data[split:])
    return b"".join(data[:3] + len(p).to_bytes(2, "big") + p for p in parts)


def test(api, workers, capacity):
    cli, check = setup_policy(api)
    cli("create packet-generator interface pg2")
    cli("set int ip address pg2 198.51.100.2/24")
    cli("set int state pg2 up")
    cli("set ip neighbor pg2 198.51.100.9 02:00:00:00:01:09 static")
    check(api.mihomo_session_outbound_add_del(is_add=True, name="mock"))
    check(api.mihomo_group_member_add_del(is_add=True, group="media", outbound="mock"))
    check(api.mihomo_group_select(group="media", outbound="mock"))
    source = IP(src="192.0.2.2", dst="198.51.100.1")
    peer = IP(src="198.51.100.9", dst="198.51.100.2")
    serial = 0

    def configure(
        override=True, first=440, limit=8192, timeout=1000, filters=(), tls=None
    ):
        proto = dict(
            count=1,
            ports=[dict(first=first, last=450)] + [dict(first=0, last=0)] * 15,
            override_destination=override,
        )
        cfg = dict(
            enable=True,
            parse_pure_ip=True,
            force_dns_mapping=True,
            timeout_ms=timeout,
            max_bytes=limit,
            http=proto,
            tls=proto if tls is None else dict(proto, override_destination=tls),
        )
        check(
            api.mihomo_sniff_set(config=cfg, count=len(filters), filters=list(filters))
        )
        assert api.mihomo_sniff_set(config=dict(cfg, max_bytes=16385)).retval
        (reply,) = api.mihomo_sniff_dump()
        assert reply.count == len(filters)
        assert (
            reply.config.max_bytes == limit and reply.config.tls.ports[0].first == first
        )

        return cfg

    def send(packet, worker=0, upstream=False):
        nonlocal serial
        serial += 1
        path = root / f"in{serial}.pcap"
        wrpcap(str(path), [packet])
        cli(
            f"packet-generator new {{ name pkt{serial} worker {worker if workers else 0} "
            f"limit 1 node ip4-input interface pg{2 if upstream else 0} pcap {path} }}"
        )
        cli(f"packet-generator enable-stream pkt{serial}")
        time.sleep(0.05)

    def capture(index):
        path = root / f"pg{index}-{serial}.pcap"
        cli(f"packet-generator capture pg{index} pcap {path}")
        return path

    def read(index, path):
        cli(f"packet-generator capture pg{index} disable")
        return list(rdpcap(str(path))) if path.exists() else []

    def exercise(
        parts, expected, *, delay=False, cancel=False, reload=None, pinned=False
    ):
        sport = 5000 + serial
        path = capture(1)
        send(source / TCP(sport=sport, dport=443, seq=100, flags="S"), worker=1)
        (reply,) = read(1, path)
        ack = (reply[TCP].seq + 1) & 0xFFFFFFFF
        seq = 101
        path = capture(2)
        for i, part in enumerate(parts):
            tcp = TCP(sport=sport, dport=443, seq=seq, ack=ack, flags="PA")
            send(source / tcp / part, worker=i % 2)
            seq += len(part)
            if i + 1 < len(parts):
                send(source / tcp / part, worker=1)  # TCP retransmission
                assert not read(2, path)
                if reload:
                    reload()
                path = capture(2)
        if delay:
            assert not read(2, path)
            path = root / f"delay{serial}.pcap"
            cli(f"packet-generator capture pg2 pcap {path}")
            time.sleep(0.3)
        packets = read(2, path)
        if cancel:
            assert not packets
        else:
            (syn,) = packets
            assert syn[TCP].flags == "S" and syn[TCP].dport == expected, syn.summary()
            path = capture(2)
            synack = TCP(
                sport=expected,
                dport=syn[TCP].sport,
                flags="SA",
                seq=500,
                ack=(syn[TCP].seq + 1) & 0xFFFFFFFF,
            )
            send(peer / synack, upstream=True)
            payload = b"".join(bytes(p[TCP].payload) for p in read(2, path))
            assert payload == b"".join(parts), payload
            if pinned:
                # A new skip rule changes the next dial only. The established
                # stream must continue with the same upstream tuple and seq.
                configure(filters=[skip])
                send(
                    peer
                    / TCP(
                        sport=expected,
                        dport=syn[TCP].sport,
                        flags="A",
                        seq=501,
                        ack=(synack.ack + len(payload)) & 0xFFFFFFFF,
                    ),
                    upstream=True,
                )
                path = capture(2)
                send(
                    source
                    / TCP(sport=sport, dport=443, seq=seq, ack=ack, flags="PA")
                    / b"continued",
                    worker=1,
                )
                (continued,) = read(2, path)
                assert continued[TCP].sport == syn[TCP].sport
                assert continued[TCP].dport == expected
                assert continued[TCP].seq == (synack.ack + len(payload)) & 0xFFFFFFFF
                assert bytes(continued[TCP].payload) == b"continued"
        check(api.sfdp_kill_session(is_all=True))
        deadline = time.monotonic() + 5
        while re.search(r"pairs [1-9]", cli("show mihomo session")) or list(
            api.sfdp_session_dump()
        ):
            assert time.monotonic() < deadline, cli("show mihomo session")
            time.sleep(0.05)

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        http = [b"GET / HTTP/1.1\r\nhOs", b"T:\tMedia.EXAMPLE.:443\r\n\r\nbody"]
        skip = dict(kind=1, pattern="+.EXAMPLE", prefix="0.0.0.0/0")
        rows = [
            dict(kind=2, pattern=f"time.*.x{i}", prefix="0.0.0.0/0") for i in range(126)
        ] + [dict(kind=3, prefix="2001:db8::/32"), skip]
        cfg = configure(filters=rows)
        for invalid in (
            rows + [skip],
            [dict(skip, kind=4)],
            [dict(skip, prefix="192.0.2.0/24")],
            [dict(skip, kind=3)],
            [dict(skip, pattern="bad*.example")],
            [dict(kind=3, prefix="198.51.100.1/24")],
        ):
            assert api.mihomo_sniff_set(
                config=cfg, count=len(invalid), filters=invalid
            ).retval
        assert api.mihomo_sniff_set(
            config=dict(cfg, enable=False), count=1, filters=[skip]
        ).retval
        (reply,) = api.mihomo_sniff_dump()
        assert reply.count == 128 and reply.filters[-1].pattern == "+.EXAMPLE"
        assert str(reply.filters[-2].prefix) == "2001:db8::/32"
        exercise(http, 9000)

        def replace_filters():
            for index in range(65):
                rule = dict(skip, pattern=f"host{index}.example")
                check(api.mihomo_sniff_set(config=cfg, count=1, filters=[rule]))

        # The final fragment uses the current skip list, while override
        # remains the one captured when this session started.
        exercise(http, 9002, reload=replace_filters, pinned=True)
        exercise(http, 9000)
        configure(filters=[dict(skip, pattern="*.example")])
        exercise([hello()], 9000)
        configure(override=False, tls=True)
        exercise(http, 9000)
        exercise([hello()], 9002)
        configure(filters=[dict(skip, pattern=".media.example")])
        exercise(http, 9002, reload=lambda: configure(override=False))
        exercise(http, 9000)
        configure()
        tls = hello()
        exercise([tls[:2], tls[2:60], tls[60:]], 9002)
        exercise([b"\x01opaque"], 9000)
        exercise([b"GET / HTTP/1.1\r\nHost: 192.0.2.1\r\n\r\n"], 9000)
        exercise([b"GET / HTTP/1.1\r\nHost: media.example\r\nHost: x\r\n\r\n"], 9000)
        configure(timeout=200, filters=[skip])
        exercise([b"GET "], None, cancel=True)
        # Reuse the cancelled slot and cross its old deadline while waiting.
        configure()
        exercise([http[0], b"t: Media", b".Example\r\n\r\n"], 9002)
        configure(timeout=200)
        exercise([b"GET "], 9000, delay=True)
        configure(limit=4)
        exercise([b"GET "], 9000)
        configure(first=444)
        exercise([b"GET "], 9000)


if __name__ == "__main__":
    main(
        test,
        extra_plugins=(
            "plugin mihomo_session_plugin.so { enable } "
            "plugin mihomo_session_unittest_plugin.so { enable }"
        ),
        description=__doc__,
    )
