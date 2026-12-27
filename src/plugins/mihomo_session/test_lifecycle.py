#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise Session pairs in an isolated no-pci VPP.

After building VPP with mihomo and mihomo_session, run from the repo root
with Scapy installed and PYTHONPATH=src/vpp-api/python:src/plugins/mihomo.

ninja -C build-root/build-m131a mihomo_session_unittest_plugin
python3 src/plugins/mihomo_session/test_lifecycle.py build-root/build-m131a
python3 src/plugins/mihomo_session/test_lifecycle.py build-root/build-m131a --workers 2
"""

from functools import partial
from pathlib import Path
import re
import tempfile
import time

from scapy.all import IP, TCP, UDP, rdpcap, wrpcap
from test_session import main, setup_policy
from vpp_papi.vpp_stats import VPPStats


def lifecycle(api, workers, capacity, client_api, pid, runtime, *, with_mock):
    cli, check = setup_policy(api)
    cli("create packet-generator interface pg2")
    cli("set int ip address pg2 198.51.100.2/24")
    cli("set int state pg2 up")
    cli("set ip neighbor pg2 198.51.100.1 02:00:00:00:01:01 static")
    cli("set sfdp timeout tenant 101 established 1")
    cli("set ip neighbor pg2 198.51.100.9 02:00:00:00:01:09 static")
    for name in ("mock", "alternate"):
        check(api.mihomo_session_outbound_add_del(is_add=True, name=name))
        check(api.mihomo_group_member_add_del(is_add=True, group="media", outbound=name))
    client = IP(src="192.0.2.2", dst="198.51.100.1")
    backend = IP(src="198.51.100.9", dst="198.51.100.2")
    serial = 0

    def diagnostics():
        commands = ("show mihomo session", "show session verbose", "show errors")
        return tuple(cli(c) for c in commands)

    def send(packets, upstream=False, worker=0):
        nonlocal serial
        serial += 1
        name = f"pkt{serial}"
        path = root / f"{name}.pcap"
        wrpcap(str(path), packets)
        cli(
            f"packet-generator new {{ name {name} worker {worker if workers else 0} "
            f"limit {len(packets)} node ip4-input "
            f"interface pg{2 if upstream else 0} pcap {path} }}"
        )
        cli(f"packet-generator enable-stream {name}")
        time.sleep(0.06)

    def capture(interface):
        path = root / f"pg{interface}-{serial}.pcap"
        cli(f"packet-generator capture pg{interface} pcap {path}")
        return path

    def read(interface, path):
        cli(f"packet-generator capture pg{interface} disable")
        assert path.exists(), diagnostics()
        return list(rdpcap(str(path)))

    def wait_empty():
        deadline = time.monotonic() + 15
        while True:
            status = cli("show mihomo session")
            sessions = cli("show session verbose")
            if (
                not re.search(r"pairs [1-9]", status)
                and not list(api.sfdp_session_dump())
                and "198.51.100." not in sessions
                and "192.0.2.2:" not in sessions
            ):
                break
            assert time.monotonic() < deadline, diagnostics()
            time.sleep(0.05)
        for accepted, released in re.findall(r"accepted (\d+) released (\d+)", status):
            assert accepted == released, status
        flows = cli("show mihomo flows")
        for name in ("local", "mock", "alternate"):
            assert f"outbound {name} refs 0" in flows, flows
        print(status)

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        outgoing = capture(2)
        # Both destinations are routable. The unbound selection must emit
        # neither a SYN nor a datagram, even with the mock plugin loaded.
        incoming = capture(1)
        send([client / TCP(sport=4900, dport=443, seq=100, flags="S")], worker=1)
        (synack,) = read(1, incoming)
        ack = (synack[TCP].seq + 1) & 0xFFFFFFFF
        tcp = TCP(sport=4900, dport=443, seq=101, ack=ack, flags="PA")
        udp = UDP(sport=4901, dport=5353)
        send([client / tcp / b"passive", client / udp / b"passive"], worker=1)
        status = cli("show mihomo session")
        assert "target 198.51.100.1:443" in status, status
        assert "target 198.51.100.1:5353" in status, status
        check(api.mihomo_group_select(group="media", outbound="mock"))
        send([client / udp / b"still passive"])
        probe = client / UDP(sport=4902, dport=5353) / b"probe"
        send([probe], worker=1)
        send([client / udp / b"pinned"])
        cli("packet-generator capture pg2 disable")
        if with_mock:
            (packet,) = rdpcap(str(outgoing))
            assert packet[IP].dst == backend.src and packet[UDP].dport == 9000
            assert bytes(packet[UDP].payload) == b"probe"
        else:
            assert not outgoing.exists() or not rdpcap(str(outgoing)), diagnostics()
        check(api.sfdp_kill_session(is_all=True))
        wait_empty()
        if not with_mock:
            return

        outgoing = capture(2)
        # Drain full dispatch batches and a partial tail from one burst.
        burst = [bytes([i]) for i in range(min(37, capacity - 2))]
        send(
            [
                client / UDP(sport=7000 + i, dport=5353) / data
                for i, data in enumerate(burst)
            ],
            worker=1,
        )
        received = read(2, outgoing)
        assert sorted(bytes(p[UDP].payload) for p in received) == burst, diagnostics()
        check(api.sfdp_kill_session(is_all=True))
        wait_empty()

        outgoing = capture(2)
        payloads = [b"abc", bytes(range(256)) * 5, b"last"]
        for i, payload in enumerate(payloads):
            send([client / UDP(sport=5000, dport=5353) / payload], worker=1 - i % 2)
        datagrams = read(2, outgoing)
        assert [bytes(p[UDP].payload) for p in datagrams] == payloads, diagnostics()
        (flow,) = api.sfdp_session_dump()
        assert flow.thread_index == (2 if workers else 0)
        assert "target 198.51.100.1:5353" in cli("show mihomo session")
        port = datagrams[0][UDP].sport
        for packet in datagrams:
            assert packet[IP].dst == backend.src
            assert packet[UDP].sport == port and packet[UDP].dport == 9000
        incoming = capture(1)
        answer = backend / UDP(sport=9000, dport=port) / b"answer"
        send([answer], upstream=True, worker=1)
        (reply,) = read(1, incoming)
        assert reply[IP].src == client.dst and reply[IP].dst == client.src
        assert reply[UDP].sport == 5353 and reply[UDP].dport == 5000
        assert bytes(reply[UDP].payload) == b"answer"
        wait_empty()

        # Cancel both live endpoints and reuse the previous tuple.
        check(api.mihomo_group_select(group="media", outbound="alternate"))
        outgoing = capture(2)
        send([client / UDP(sport=5000, dport=5353) / b"reuse"], worker=1)
        (reused,) = read(2, outgoing)
        assert reused[UDP].dport == 9001 and bytes(reused[UDP].payload) == b"reuse"
        check(api.mihomo_group_select(group="media", outbound="mock"))
        assert "target 198.51.100.1:5353" in cli("show mihomo session")
        check(api.sfdp_tenant_drain(tenant_id=101, context_id=101))
        wait_empty()

        if workers:
            check(api.mihomo_group_select(group="media", outbound="local"))
            send(
                [
                    client / UDP(sport=6000 + i, dport=5353) / b"full"
                    for i in range(140)
                ],
                worker=1,
            )
            status = cli("show mihomo session")
            assert "pairs 128 " in status and "full 12" in status, status
            check(api.sfdp_kill_session(is_all=True))
            wait_empty()
            check(api.mihomo_group_select(group="media", outbound="mock"))

        # The mock refuses a different destination before vnet_connect.
        refused = IP(src=client.src, dst="198.51.100.3")
        send([refused / UDP(sport=5098, dport=5353) / b"refused"], worker=1)
        wait_empty()

        def start_handshake(sport):
            incoming = capture(1)
            send([client / TCP(sport=sport, dport=443, seq=100, flags="S")], worker=1)
            (synack,) = read(1, incoming)
            assert synack[TCP].flags == "SA" and synack[TCP].ack == 101
            return (synack[TCP].seq + 1) & 0xFFFFFFFF

        def handshake(sport, *, switch_after_syn=False, early=b"", batch_fin=False):
            ack = start_handshake(sport)
            if switch_after_syn:
                check(api.mihomo_group_select(group="media", outbound="mock"))
            outgoing = capture(2)
            flags = "PA" if early else "A"
            tcp = TCP(sport=sport, dport=443, seq=101, ack=ack, flags=flags)
            packets = [client / tcp / early]
            if batch_fin:
                fin = TCP(
                    sport=sport, dport=443, seq=101 + len(early), ack=ack, flags="FA"
                )
                packets.append(client / fin)
            send(packets)
            (syn,) = read(2, outgoing)
            assert syn[TCP].flags == "S"
            assert syn[IP].dst == backend.src
            assert syn[TCP].dport == (9001 if switch_after_syn else 9000)
            return ack, syn[TCP].sport, (syn[TCP].seq + 1) & 0xFFFFFFFF

        send([client / TCP(sport=5099, dport=443, seq=100, flags="S")], worker=1)
        assert "SYN_RCVD" in cli("show session verbose").replace("SYN-RCVD", "SYN_RCVD")
        wait_empty()
        # A rejected TCP option leaves no child. A valid SYN with the
        # same tuple must be able to retry the reserved SFDP slot.
        malformed = TCP(sport=5100, dport=443, seq=100, flags="S", dataofs=6)
        send([client / malformed / b"\x02\x01\x00\x00"], worker=1)
        (pending,) = api.sfdp_session_dump()
        assert "192.0.2.2:5100" not in cli("show session verbose")
        handshake(5100)
        (retried,) = api.sfdp_session_dump()
        assert retried.session_id == pending.session_id and retried.state == 1
        check(api.sfdp_kill_session(is_all=True))
        wait_empty()
        # The client handshake succeeded but the upstream never answers.
        # The connect callback must use the DPO pinned by the SYN.
        check(api.mihomo_group_select(group="media", outbound="alternate"))
        handshake(5101, switch_after_syn=True)
        wait_empty()
        # No further client packets should be needed to deliver the data
        # and FIN when the upstream completes its handshake.
        early = b"early data"
        # A separate FIN in the same frame can reach SFDP before the
        # transport's queued accept callback is dispatched.
        for sport, batch_fin in ((5102, False), (5103, True)):
            ack, port, start = handshake(sport, early=early, batch_fin=batch_fin)
            if not batch_fin:
                fin = TCP(
                    sport=sport, dport=443, seq=101 + len(early), ack=ack, flags="FA"
                )
                send([client / fin])
            outgoing = capture(2)
            synack = TCP(sport=9000, dport=port, seq=500, ack=start, flags="SA")
            send([backend / synack], upstream=True)
            packets = read(2, outgoing)
            assert b"".join(bytes(p[TCP].payload) for p in packets) == early, diagnostics()
            if not any(p[TCP].flags.F for p in packets):
                outgoing = capture(2)
                received = (start + len(early)) & 0xFFFFFFFF
                tcp = TCP(sport=9000, dport=port, seq=501, ack=received, flags="A")
                send([backend / tcp], upstream=True)
                packets = read(2, outgoing)
            assert any(p[TCP].flags.F for p in packets), diagnostics()
            check(api.sfdp_kill_session(is_all=True))
            wait_empty()
        # A FIN on the final ACK itself closes SYN_RCVD in VPP TCP.
        # Transport skips accept, so the application must never connect.
        ack = start_handshake(5104)
        incoming = capture(1)
        outgoing = capture(2)
        final = TCP(sport=5104, dport=443, seq=101, ack=ack, flags="FPA")
        send([client / final / early])
        (reply,) = read(1, incoming)
        assert reply[TCP].flags == "FA" and reply[TCP].dport == 5104
        cli("packet-generator capture pg2 disable")
        assert not outgoing.exists() or not rdpcap(str(outgoing)), diagnostics()
        wait_empty()

        ack, port, start = handshake(5200)

        def upload(seq, flags="A", data=b"", reply=ack):
            tcp = TCP(sport=5200, dport=443, seq=seq, ack=reply, flags=flags)
            return client / tcp / data

        def response(seq, received, flags="A", data=b"", window=65535):
            tcp = TCP(
                sport=9000, dport=port, seq=seq, ack=(start + received) & 0xFFFFFFFF,
                flags=flags, window=window,
            )
            return backend / tcp / data

        send([response(500, 0, "SA", window=0)], upstream=True)
        # Fill the upstream TX FIFO while its peer advertises a zero window.
        data = bytes(range(256)) * 384
        for first in range(0, len(data), 32768):
            send(
                [
                    upload(101 + offset, "PA", data[offset : offset + 1024])
                    for offset in range(first, first + 32768, 1024)
                ]
            )
        status = cli("show mihomo session")
        assert re.search(r"blocked [1-9]", status), diagnostics()
        stats = VPPStats(socketname=str(Path(runtime) / "stats.sock"))
        try:
            for key in ("accepted", "released", "full", "forwarded", "blocked"):
                metric = "forwarded-bytes" if key == "forwarded" else key
                expected = [int(v) for v in re.findall(rf"{key} (\d+)", status)]
                assert len(expected) == workers + 1
                assert [row[0] for row in stats[f"/mihomo/session/{metric}"]] == expected
        finally:
            stats.disconnect()
        received = bytearray()
        for _ in range(32):
            outgoing = capture(2)
            send([response(501, len(received))], upstream=True)
            for packet in read(2, outgoing):
                segment = packet[TCP]
                offset = (segment.seq - start) & 0xFFFFFFFF
                assert offset <= len(received), (offset, len(received))
                received.extend(bytes(segment.payload)[len(received) - offset :])
            if len(received) >= len(data):
                break
        assert received == data, (len(received), diagnostics())
        send([response(501, len(received))], upstream=True)
        start += len(data)
        base = 101 + len(data)
        outgoing = capture(2)
        send([upload(base, "PA", b"upload")])
        packets = read(2, outgoing)
        payload = b"".join(bytes(p[TCP].payload) for p in packets)
        assert payload == b"upload", diagnostics()
        send([response(501, 6)], upstream=True)
        outgoing = capture(2)
        send([upload(base + 6, "FA")])
        assert any(p[TCP].flags.F for p in read(2, outgoing)), diagnostics()
        # The upstream may answer beyond the embryonic timeout.
        time.sleep(1.2)
        incoming = capture(1)
        send([response(501, 7, "PA", b"download")], upstream=True)
        packets = read(1, incoming)
        payload = b"".join(bytes(p[TCP].payload) for p in packets)
        assert payload == b"download", diagnostics()
        send([upload(base + 7, reply=(ack + 8) & 0xFFFFFFFF)])
        incoming = capture(1)
        send([response(509, 7, "FA")], upstream=True)
        assert any(p[TCP].flags.F for p in read(1, incoming)), diagnostics()
        send([upload(base + 7, reply=(ack + 9) & 0xFFFFFFFF)])
        wait_empty()


if __name__ == "__main__":
    plugins = "plugin mihomo_session_plugin.so { enable }"
    main(
        partial(lifecycle, with_mock=False),
        extra_plugins=plugins,
        description=__doc__,
        with_runtime=True,
    )
    main(
        partial(lifecycle, with_mock=True),
        extra_plugins=plugins + " plugin mihomo_session_unittest_plugin.so { enable }",
        description=__doc__,
        with_runtime=True,
    )
