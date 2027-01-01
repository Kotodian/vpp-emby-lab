#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise the IPv4 DNS resolver against a local packet-generator peer with DPDK no-pci.

ninja -C <build-dir> mihomo_dns_test_plugin
PYTHONPATH=src/vpp-api/python python3 src/plugins/mihomo_dns/test_resolver.py \
    <build-dir> [--workers 2]
"""

import argparse
import os
import re
from pathlib import Path
from socket import inet_aton
from struct import pack, unpack, unpack_from
import subprocess
import tempfile
import time

from vpp_papi import VPPApiClient
from dns_test_client import Probe


def wait_for(predicate):
    deadline = time.monotonic() + 3
    while not predicate():
        if time.monotonic() > deadline:
            raise AssertionError("timed out waiting for VPP")
        time.sleep(0.01)


def check_dns(client, runtime, workers, probe):
    api = client.api

    def cli(command):
        result = api.cli_inband(cmd=command)
        assert result.retval == 0, (command, result)
        return result.reply

    def counters():
        output = cli("show node mihomo-dns-rx counters verbose")
        return {
            (int(thread), name): int(count)
            for name, thread, count in re.findall(
                r"\b(local|remote)\s+\d+\s+(\d+)\s+(\d+)", output
            )
        }

    def udp_counts():
        output = cli("show node udp4-input counters verbose")
        counts = {}
        for name in ("enqueued", "fifo_full"):
            rows = re.findall(rf"\b{name}\s+\d+\s+\d+\s+(\d+)", output)
            assert len(rows) == workers + 1, output
            counts[name] = sum(map(int, rows))
        return counts

    def timer_calls():
        output = cli("show node mihomo-dns-sched verbose")
        rows = re.findall(
            r"^\s*(\d+)\s+(\d+)\s+\d+\s+\d+\s+\d+\s+\d+\s*$", output, re.M
        )
        assert len(rows) == workers + 1, output
        return sum(int(calls) for _, calls in rows)

    stats = probe.stats
    dump = api.mihomo_dns_resolver_dump

    def resolve(name="node.example", poll=False):
        thread = 2 if workers and name.lower().startswith("peer.") else probe.thread
        reply = probe.resolve(name=name, lookup_only=poll, thread=thread)
        assert reply.retval == 0, reply
        return reply

    def configure(server="192.0.2.53", capacity=1, timeout_ms=750):
        return api.mihomo_dns_config(
            enable=True, server=server, capacity=capacity, timeout_ms=timeout_ms
        )

    capture = runtime / "queries.pcap"

    def queries():
        data = capture.read_bytes() if capture.exists() else b""
        offset = 24
        packets = []
        while offset + 16 <= len(data):
            size = unpack_from("<I", data, offset + 8)[0]
            packet = data[offset + 16 : offset + 16 + size]
            offset += 16 + size
            # A reply to a disabled listener can elicit ICMP unreachable.
            if len(packet) == size and packet[23] == 17:
                packets.append(packet)
        return packets

    def query(number, label="Node", port=53, *, retry=False):
        if not retry:
            assert resolve(f"{label}.EXAMPLE.").state == 1

        wait_for(lambda: len(queries()) >= number)
        packets = queries()
        assert len(packets) == number, "unexpected extra DNS queries"
        packet = packets[-1]
        assert packet[26:34] == inet_aton("192.0.2.1") + inet_aton("192.0.2.53")
        assert packet[36:38] == pack("!H", port)
        assert packet[44:54] == pack("!5H", 256, 1, 0, 0, 0)
        assert packet[54:59] == b"\x04" + label.lower().encode()
        assert packet[59:] == b"\x07example\0\0\1\0\1"
        return packet

    responses = 0

    def respond(
        packet,
        ttl=1,
        flags=0x8180,
        owner=b"\xc0\x0c",
        alias=False,
        source="192.0.2.53",
        address="203.0.113.9",
        worker=0,
        copies=1,
        start=True,
        stale_prefix=0,
        rate=0,
    ):
        nonlocal responses
        responses += 1
        name = f"reply{responses}"
        path = runtime / f"{name}.pcap"
        count = 0 if flags != 0x8180 else 1 + int(alias)
        dns = packet[42:44] + pack("!5H", flags, 1, count, 0, 0) + packet[54:]
        if alias:
            target = b"\x03cdn\xc0\x11"
            dns += owner + pack("!HHIH", 5, 1, 1, len(target)) + target
            owner = target
        if count:
            dns += owner + pack("!HHIH", 1, 1, ttl, 4) + inet_aton(address)
        udp = packet[36:38] + packet[34:36] + pack("!HH", 8 + len(dns), 0) + dns
        ip = pack("!BBHHHBBH", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0)
        ip += inet_aton(source) + packet[26:30]
        total = sum(unpack("!10H", ip))
        while total >> 16:
            total = (total & 65535) + (total >> 16)
        ip = ip[:10] + pack("!H", 65535 - total) + ip[12:]
        frame = packet[6:12] + packet[:6] + b"\x08\x00" + ip + udp
        record = pack("<IIII", 0, 0, len(frame), len(frame))
        prefix = b""
        if stale_prefix:
            # Change only the DNS transaction ID. These UDP packets have no checksum.
            stale = bytearray(frame)
            stale[-len(dns)] ^= 1
            prefix = (record + stale) * stale_prefix
        path.write_bytes(
            pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + prefix + record + frame
        )
        copies += stale_prefix
        pace = f"rate {rate} " if rate else ""
        cli(
            f"packet-generator new {{ name {name} limit {copies} worker {worker} "
            f"{pace}interface pg0 pcap {path} }}"
        )
        if start:
            cli(f"packet-generator enable-stream {name}")

    assert configure().retval < 0
    cli("session enable")
    assert not dump()
    disabled = probe.resolve(name="node.example").retval
    assert disabled < 0
    assert stats().queries == stats().in_use == 0
    assert configure("0.0.0.0").retval < 0
    assert configure().retval == 0
    maximum = ("a" * 63 + ".") * 3 + "b" * 59
    assert probe.resolve(name=maximum + "02").retval < 0
    assert stats().send_errors == 1 and stats().in_use == 0
    cli("create packet-generator interface pg0")
    cli("set int ip address pg0 192.0.2.1/24")
    cli("set int state pg0 up")
    cli("set ip neighbor pg0 192.0.2.53 02:00:00:00:00:53 static")
    # PG counts asynchronous ICMP errors too. Reopening a full capture
    # truncates the history used by query() to check cumulative DNS counts.
    cli(f"packet-generator capture pg0 pcap {capture}")
    for invalid in ("bad..name", "-host", "a" * 64):
        assert probe.resolve(name=invalid).retval < 0
    first = query(1)
    assert resolve().state == 1
    assert configure().retval == 0
    assert probe.resolve(name="other.example").retval < 0
    assert stats().joined == stats().full == stats().pending == 1
    if workers:
        assert probe.resolve("node.example", thread=2).retval < 0
        assert probe.values("full") == [0, 1, 1]
    respond(first, owner=b"\xc0\x1e")
    wait_for(lambda: stats().invalid == 1)
    respond(first, ttl=60, alias=True)
    wait_for(lambda: resolve(poll=True).state == 2)
    hit = resolve()
    assert str(hit.address) == "203.0.113.9" and 0 < hit.remaining_ms <= 1000
    assert stats().queries == stats().hits == stats().peak == 1
    # No API polling or further packets while the owner timer fires.
    time.sleep(1.1)
    assert stats().expired == 1 and stats().in_use == 0
    assert resolve(poll=True).state == 0
    old = query(2)
    time.sleep(0.85)
    assert stats().timeouts == 1 and stats().pending == 0
    new = query(3)
    respond(old)
    wait_for(lambda: stats().late == 1)
    assert resolve(poll=True).state == 1
    # With capacity one, worker 1 must notify worker 0 to read the reply.
    previous = counters()
    respond(new, worker=int(workers > 0))
    wait_for(lambda: stats().resolved == 2)
    assert resolve(poll=True).state == 2
    if workers:
        current = counters()
        assert current[2, "remote"] == previous[2, "remote"] + 1
        assert current[1, "local"] == previous[1, "local"] + 1
        assert current[0, "local"] == current[2, "local"] == 0
    assert configure("192.0.2.54").retval == 0
    assert stats().in_use == 0
    assert configure().retval == 0
    respond(query(4), flags=0x8183)
    wait_for(lambda: stats().failed == 1)
    respond(query(5), ttl=0)
    wait_for(lambda: stats().failed == 2)
    assert stats().in_use == 0
    stale = query(6)
    assert configure("192.0.2.54").retval == 0
    respond(stale)
    wait_for(lambda: stats().invalid == 2)
    assert configure().retval == 0
    retired = query(7)
    assert api.mihomo_dns_config(enable=False).retval == 0
    respond(retired)
    assert stats().in_use == 0
    assert configure(capacity=2).retval == 0
    node = query(8)
    peer = query(9, "Peer")
    respond(retired)
    wait_for(lambda: stats().late >= 2)
    respond(node, source="192.0.2.54")
    wait_for(lambda: stats().invalid == 3)
    assert stats().pending == 2

    # Start both streams together and account for every duplicate or drop.
    for i in range(1, responses + 1):
        cli(f"packet-generator delete reply{i}")
    local_before = counters()
    respond(node, ttl=30, start=False)
    respond(peer, ttl=30, worker=int(workers > 0), start=False)
    cli("packet-generator enable-stream")
    wait_for(lambda: stats().resolved == 4)
    assert resolve(poll=True).state == resolve("peer.example", poll=True).state == 2
    assert stats().peak == stats().in_use == 2
    assert probe.values("in_use") == ([0, 1, 1] if workers else [2])
    local_after = counters()
    assert (node[34:36] != peer[34:36]) == bool(workers)
    for thread in ([1, 2] if workers else [0]):
        assert local_after[thread, "local"] - local_before[thread, "local"] == (
            1 if workers else 2
        )
        assert local_after[thread, "remote"] == local_before[thread, "remote"]

    # Exercise both the steady cross-worker stream and the unpaced burst.
    def accounted():
        udp = udp_counts()
        consumed = stats().late - before.late
        return (
            consumed == udp["enqueued"] - udp_before["enqueued"]
            and consumed + udp["fifo_full"] - udp_before["fifo_full"] == 4096
        )

    for rate in ([100000, 0] if workers else [0]):
        cli(f"packet-generator delete reply{responses - 1}")
        cli(f"packet-generator delete reply{responses}")
        before = stats()
        udp_before = udp_counts()
        respond(node, copies=2048, worker=int(workers > 0), start=False, rate=rate)
        respond(peer, copies=2048, start=False, rate=rate)
        cli("packet-generator enable-stream")
        wait_for(accounted)
        consumed = stats().late - before.late
        print(
            f"4096 duplicates at {rate or 'unpaced'}: {consumed} consumed, {4096 - consumed} FIFO drops"
        )
        assert consumed == 4096
    if workers:
        assert counters()[0, "local"] == 0
        for thread in (1, 2):
            assert counters()[thread, "remote"] > local_after[thread, "remote"]
    # The same FIFO must deliver another datagram after the burst drains.
    respond(node, worker=int(workers > 0))
    wait_for(lambda: stats().late == before.late + consumed + 1)
    cli(f"packet-generator delete reply{responses}")
    cli("packet-generator enable-stream")
    assert api.mihomo_dns_config(enable=False).retval == 0
    cli("packet-generator disable-stream")
    assert configure().retval == 0
    for i in (responses - 2, responses - 1):
        cli(f"packet-generator delete reply{i}")
    # Two local PG streams share a listener. The only current answer arrives
    # at the end of the eighth pair of frames, before the FIFO drains.
    fresh = query(10)
    stale = bytearray(fresh)
    stale[42] ^= 1
    before = stats()
    udp_before = udp_counts()
    respond(stale, copies=2048, start=False)
    respond(fresh, stale_prefix=2047, start=False)
    cli("packet-generator enable-stream")
    wait_for(lambda: stats().resolved == 5 and stats().late == before.late + 4095)
    assert udp_counts()["fifo_full"] == udp_before["fifo_full"]
    assert str(resolve(poll=True).address) == "203.0.113.9"
    # A short request deadline preempts a longer cache TTL on the same owner.
    assert configure(capacity=4).retval == 0
    cached = query(11)
    respond(cached, ttl=0x7FFFFFFF)
    wait_for(lambda: stats().resolved == 6)
    calls = timer_calls()
    query(12, "Host")
    time.sleep(0.85)
    state = stats()
    assert state.timeouts == 2 and state.pending == 0 and state.in_use == 1
    # Only the short timeout should wake the owner during the long TTL.
    wakes = timer_calls() - calls
    assert 0 < wakes <= 4, wakes
    calls = timer_calls()
    for _ in range(8):
        hit = resolve(poll=True)
        assert hit.state == 2 and hit.remaining_ms > 2_147_483_640_000
    assert timer_calls() == calls

    # The worker may see the cached value or the disabled resolver.
    probe.start("node.example", lookup_only=True)
    assert api.mihomo_dns_config(enable=False).retval == 0
    reply = probe.result()
    assert reply.retval == disabled or (reply.retval == 0 and reply.state == 2)
    final = stats()
    assert final.queries == state.queries == 12
    assert not dump() and final.peak == final.in_use == final.pending == 0

    # Resume after an empty wheel has been idle. Reuse the same slot with
    # a 1 ms request, including after the prior timer was canceled.
    assert configure(timeout_ms=1).retval == 0
    query(13)
    time.sleep(0.02)
    assert stats().timeouts == 3 and stats().in_use == 0
    calls = timer_calls()
    time.sleep(1.1)
    assert timer_calls() == calls
    query(14)
    time.sleep(0.02)
    assert stats().timeouts == 4 and stats().in_use == 0

    # Change configuration while the old owner still has a live timer.
    assert configure(timeout_ms=100).retval == 0
    stale = query(15)
    assert configure(timeout_ms=60000).retval == 0
    current = query(16)
    respond(stale)
    time.sleep(0.15)
    assert stats().pending == 1 and stats().timeouts == 4
    respond(current, ttl=1)
    wait_for(lambda: stats().resolved == 7)
    time.sleep(1.1)
    assert stats().expired == 2 and stats().in_use == 0
    assert api.mihomo_dns_config(enable=False).retval == 0
    assert "mihomo-dns" not in cli("show app")
    # Port is part of the peer identity, even with the same IPv4 address.
    first = dict(server="192.0.2.53", transport=0)
    second = dict(first, port=5353)

    def replace(peers):
        return api.mihomo_dns_upstreams(
            count=len(peers), endpoints=peers, capacity=1, timeout_ms=800
        )

    assert replace([first, second]).retval == 0
    assert [cfg.item.endpoint.port for cfg in dump()] == [53, 5353]
    old = query(17)
    assert resolve().state == 1
    assert replace([first, dict(first, port=53)]).retval < 0
    assert (
        replace([first, dict(second, transport=2, hostname="test.example")]).retval < 0
    )
    assert replace([first, second]).retval == 0
    assert stats().pending == 1
    respond(old, flags=0x8182)
    new = query(18, port=5353, retry=True)
    assert new[42:44] != old[42:44]
    respond(old)
    respond(new[:36] + old[36:38] + new[38:])
    time.sleep(0.05)
    assert stats().pending == 1
    respond(new, ttl=0)
    wait_for(lambda: stats().pending == 0)
    query(19, "Host", port=5353)
    backup = query(20, "Host", retry=True)
    respond(backup)
    wait_for(lambda: stats().resolved == 8)
    assert resolve("host.example", poll=True).state == 2
    assert stats().queries == 18 and stats().timeouts == 4
    assert replace([second, first]).retval == 0
    respond(query(21, port=5353), flags=0x8183)
    wait_for(lambda: stats().failed == 4)
    assert stats().pending == 0
    respond(query(22), ttl=10)
    wait_for(lambda: stats().resolved == 9)
    assert api.mihomo_dns_config(enable=False).retval == 0
    assert not dump()

    def configure_groups(items, capacity=4):
        return api.mihomo_dns_resolvers(
            capacity=capacity, count=len(items), endpoints=items
        )

    def item(group, port, timeout=900):
        return dict(
            resolver_id=group, timeout_ms=timeout, endpoint=dict(first, port=port)
        )

    def lookup(group, name="node.example", poll=True):
        result = probe.resolve(resolver_id=group, lookup_only=poll, name=name)
        assert result.retval == 0, result
        return result

    groups = [item(7, 5353, 1500), item(0, 53)]
    assert configure_groups(groups).retval == 0
    snapshot = dump()
    assert len(snapshot) == 2
    for cfg, expected in zip(snapshot, reversed(groups)):
        assert cfg.capacity == 4
        assert cfg.item.resolver_id == expected["resolver_id"]
        assert cfg.item.timeout_ms == expected["timeout_ms"]
        assert cfg.item.endpoint.port == expected["endpoint"]["port"]
    assert probe.resolve(resolver_id=1, name="node.example").retval < 0
    assert configure_groups(list(reversed(groups))).retval == 0
    assert configure_groups([groups[0]]).retval < 0
    assert configure_groups([*groups, item(7, 5500, 500)]).retval < 0
    assert configure_groups([*groups, item(8, 5400)]).retval < 0
    assert [r.item for r in dump()] == [r.item for r in snapshot]
    default = query(23)
    assert lookup(0, "NODE.example.", False).state == 1
    assert lookup(7).state == 0
    assert lookup(7, poll=False).state == 1
    other = query(24, port=5353, retry=True)
    assert stats().pending == 2
    respond(other, address="203.0.113.77", ttl=60, worker=int(workers > 0))
    respond(default, ttl=60)
    wait_for(lambda: stats().pending == 0)
    assert str(resolve(poll=True).address) == "203.0.113.9"
    assert str(lookup(7, "NODE.EXAMPLE.").address) == "203.0.113.77"
    assert configure_groups([item(7, 5354, 1500), groups[1]]).retval == 0
    assert dump()[1].item.endpoint.port == 5354
    assert lookup(7).state == 0 and lookup(0).state == 2
    assert lookup(7, poll=False).state == 1
    active = query(25, port=5354, retry=True)
    assert configure_groups([item(7, 5354, 1500), item(0, 53, 120)]).retval == 0
    assert lookup(7).state == 1 and lookup(0).state == 0
    stale = query(26)
    time.sleep(0.2)
    assert lookup(0).state == 0 and lookup(7).state == 1
    respond(stale)
    respond(active, address="203.0.113.70", ttl=60)
    wait_for(lambda: lookup(7).state == 2)
    assert str(lookup(7).address) == "203.0.113.70"
    assert lookup(0).state == 0
    # The same endpoint can serve independent groups.
    assert configure_groups([item(0, 53), item(7, 53)]).retval == 0
    pending = query(27)
    assert lookup(7, poll=False).state == 1
    retired = query(28, retry=True)
    assert configure_groups([item(0, 53)]).retval == 0
    respond(retired)
    respond(pending, ttl=60)
    wait_for(lambda: lookup(0).state == 2)
    assert stats().in_use == 1 and stats().pending == 0
    full = [
        item(group, 5300 + group * 8 + peer) for group in range(8) for peer in range(8)
    ]
    before_flush = timer_calls()
    assert configure_groups(full).retval == 0
    wait_for(lambda: timer_calls() > before_flush)
    snapshot = dump()
    assert len(snapshot) == 64
    assert [r.item.endpoint.port for r in snapshot] == list(range(5300, 5364))
    assert configure_groups([]).retval == 0
    assert not dump()
    assert "mihomo-dns" not in cli("show app")
    # These 255-byte wire names share a bucket with four slots on the owner.
    # A negative response removes a middle link before its index is reused.
    assert (
        configure_groups([item(0, 53, 5000)], capacity=8 if workers else 4).retval == 0
    )
    names = [maximum + suffix for suffix in ("02", "04", "05", "09")]
    for name in names:
        assert lookup(0, name, poll=False).state == 1
    for name in names:
        assert lookup(0, name.upper()).state == 1
    wire = b"".join(bytes([len(part)]) + part.encode() for part in names[1].split("."))
    wait_for(lambda: len(queries()) == 32)
    packet = queries()[-3]
    assert packet[54:-5] == wire
    respond(packet, flags=0x8183)
    wait_for(lambda: lookup(0, names[1]).state == 0)
    assert lookup(0, maximum + "10", poll=False).state == 1
    for name in (names[0], names[2], names[3], maximum + "10"):
        assert lookup(0, name).state == 1
    assert probe.resolve(name=names[0] + "z").retval < 0
    assert configure_groups([]).retval == 0
    assert stats().in_use == 0
    print("resolver isolation, selective reload and shared peer passed")
    print(f"long TTL and pending timeout: {wakes} scheduler calls in 850 ms")
    print(stats())


def main(check=check_dns):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--workers", type=int, choices=(0, 2), default=0)
    args = parser.parse_args()
    build = args.build.resolve()
    plugins = next(build.glob("lib*/**/vpp_plugins/mihomo_dns_plugin.so")).parent
    with tempfile.TemporaryDirectory(prefix="mihomo-") as runtime:
        tag = Path(runtime).name
        config = f"""
unix {{ nodaemon runtime-dir {runtime} }}
api-segment {{ prefix {tag} }}
socksvr {{ socket-name {runtime}/api.sock }}
statseg {{ socket-name {runtime}/stats.sock }}
buffers {{ page-size 4K }}
plugins {{ path {plugins}:{build}/dns-test-plugins plugin default {{ disable }}
          plugin mihomo_dns_test_plugin.so {{ enable }}
          plugin dpdk_plugin.so {{ enable }} plugin mihomo_dns_plugin.so {{ enable }} }}
dpdk {{ no-pci no-vmbus no-hugetlb file-prefix {tag} }}
"""
        if args.workers:
            main_cpu, first, second = sorted(os.sched_getaffinity(0))[:3]
            config += (
                f"cpu {{ main-core {main_cpu} corelist-workers {first},{second} }}"
            )
        sock = Path(runtime) / "api.sock"
        with subprocess.Popen([build / "bin/vpp", *config.split()]) as process:
            try:
                deadline = time.monotonic() + 10
                while not sock.exists():
                    if process.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("VPP failed to start")
                    time.sleep(0.05)
                files = (build / "CMakeFiles").rglob("*.api.json")
                client = VPPApiClient(
                    apifiles=[str(f) for f in files], server_address=str(sock)
                )
                client.connect("mihomo-dns-test")
                try:
                    with Probe(client.api, Path(runtime), args.workers) as probe:
                        check(client, Path(runtime), args.workers, probe)
                finally:
                    client.disconnect()
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()


if __name__ == "__main__":
    main()
