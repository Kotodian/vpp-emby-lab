#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run like test_resolver.py with Scapy and the same no-pci PG harness."""

import time
from ipaddress import IPv4Address
from scapy.all import DNS, DNSQR, DNSRR, Ether, IP, UDP, rdpcap, wrpcap
from test_resolver import main, wait_for


def check_intercept(client, root, workers, probe):
    api = client.api

    def cli(command):
        reply = api.cli_inband(cmd=command)
        assert reply.retval == 0, (command, reply)
        return reply.reply.strip()

    cli("session enable")
    cli("create packet-generator interface pg0")
    cli("set int ip address pg0 192.0.2.1/24")
    cli("set int state pg0 up")
    for host in (2, 53):
        cli(f"set ip neighbor pg0 192.0.2.{host} 02:00:00:00:00:{host:02x} static")
    capture = root / "tx.pcap"
    cli(f"packet-generator capture pg0 pcap {capture}")
    index = api.sw_interface_dump(name_filter_valid=True, name_filter="pg0")[
        0
    ].sw_if_index
    config = dict(table_id=101, base="198.18.0.0", prefix_len=16, capacity=1, ttl=1)

    def pool(enable=True, patterns=("+.real.test",), **changes):
        return api.mihomo_fakeip_config(
            enable=enable,
            pool=dict(config, **changes),
            count=len(patterns),
            filters=[dict(pattern=p) for p in patterns],
        ).retval

    def intercept(enable=True, fakeip=True):
        return api.mihomo_dns_intercept(
            enable=enable, sw_if_index=index, table_id=101, fakeip=fakeip
        ).retval

    def leases(cursor=0):
        page = api.mihomo_fakeip_leases_get(table_id=101, cursor=cursor)
        assert page.retval == 0 and page.count == len(page.leases) <= 64, page
        return page

    def restore(*rows):
        return api.mihomo_fakeip_restore(
            table_id=101, count=len(rows), leases=list(rows)
        ).retval

    def lease(slot, name, ms=1000):
        address = IPv4Address("198.18.0.4") + slot
        return dict(address=str(address), name=name, remaining_ms=ms)

    assert pool(base="192.0.2.0", prefix_len=24) < 0
    assert pool(base="198.18.0.1") < 0
    for invalid in ("bad..test", "bad*.test", "*bad", "time.**.com"):
        assert pool(patterns=[invalid]) < 0
    # Bind before publication, then reuse the original pool index for another table.
    assert intercept() == 0
    assert pool(base="198.19.0.0") == pool() == 0
    assert pool(enable=False) == 0
    assert pool(table_id=102, base="198.19.0.0") == 0
    assert pool() == 0
    assert pool(enable=False, table_id=102) == 0
    assert api.mihomo_fakeip_dump()[0].filter.pattern == "+.real.test"
    assert intercept() == 0
    assert api.mihomo_dns_intercept_dump()[0].sw_if_index == index

    def send(packet, worker=0, start=True):
        name = f"rx{packet[DNS].id}_{worker}"
        path = root / f"{name}.pcap"
        wrpcap(str(path), [packet])
        cli(
            f"packet-generator new {{ name {name} limit 1 worker {worker} "
            f"node ip4-input interface pg0 pcap {path} }}"
        )
        if start:
            cli(f"packet-generator enable-stream {name}")

    def request(seq, label="Node.Test", **kwargs):
        send(
            IP(src="192.0.2.2", dst="203.0.113.53")
            / UDP(sport=20000 + seq, dport=53)
            / DNS(id=seq, rd=1, qd=DNSQR(qname=label)),
            **kwargs,
        )

    def packets():
        if not capture.exists() or capture.stat().st_size < 24:
            return []
        return [p for p in rdpcap(str(capture)) if DNS in p]

    def reply(seq, address="198.18.0.4", rcode=0):
        def answers():
            return [p for p in packets() if p[DNS].qr and p[DNS].id == seq]

        wait_for(answers)
        (packet,) = answers()
        assert packet[IP].src == "203.0.113.53" and packet[IP].dst == "192.0.2.2"
        assert packet[UDP].sport == 53 and packet[UDP].dport == 20000 + seq
        assert packet[DNS].rcode == rcode, packet.show(dump=True)
        if rcode:
            assert packet[DNS].ancount == 0
        else:
            assert packet[DNS].an.rdata == address
        original = bytes(packet)
        del packet[IP].chksum, packet[UDP].chksum
        assert bytes(Ether(bytes(packet))) == original

    peer = int(bool(workers))
    request(1, start=False)
    request(2, "node.test", worker=peer, start=False)
    cli("packet-generator enable")
    reply(1)
    reply(2)
    assert cli("test mihomo mapping 102 198.18.0.4") == "missing"
    assert cli("test mihomo mapping hold 101 198.18.0.4") == "node.test"
    assert pool() == 0
    assert pool(capacity=2) < 0
    assert pool(enable=False) < 0
    request(3, "other.test")
    reply(3, rcode=2)
    time.sleep(1.1)
    assert cli("test mihomo mapping 101 198.18.0.4") == "missing"
    assert cli("test mihomo mapping name") == "node.test"
    assert not leases().count
    assert restore(lease(0, "node.test")) == -116
    assert restore(lease(0, "other.test")) == -116
    request(4, "other.test")
    reply(4, rcode=2)
    cli("test mihomo mapping release")
    time.sleep(0.15)
    request(5, "other.test")
    reply(5)
    assert cli("test mihomo mapping 101 198.18.0.4") == "other.test"
    assert pool(enable=False) == 0 and not api.mihomo_fakeip_dump()
    assert api.mihomo_fakeip_leases_get(table_id=101).retval < 0
    assert restore(lease(0, "other.test")) < 0
    assert pool() == 0
    request(6)
    reply(6, rcode=2)

    def resolver(timeout):
        assert (
            api.mihomo_dns_config(
                enable=True, server="192.0.2.53", capacity=16, timeout_ms=timeout
            ).retval
            == 0
        )

    resolver(1500)
    request(7, "one.real.test")
    request(8, "ONE.real.test", worker=peer)
    wait_for(lambda: probe.stats().joined == 1)
    (upstream,) = [p for p in packets() if not p[DNS].qr]
    send(
        IP(src=upstream[IP].dst, dst=upstream[IP].src)
        / UDP(sport=53, dport=upstream[UDP].sport)
        / DNS(
            id=upstream[DNS].id,
            qr=1,
            qd=upstream[DNS].qd,
            an=DNSRR(rrname="one.real.test", ttl=60, rdata="203.0.113.7"),
        ),
        worker=peer,
    )
    reply(7, "203.0.113.7")
    reply(8, "203.0.113.7")
    assert intercept(fakeip=False) == 0
    request(9, "one.real.test")
    reply(9, "203.0.113.7")
    assert probe.stats().queries == probe.stats().hits == 1
    request(10)
    wait_for(lambda: probe.stats().pending == 1)
    resolver(120)
    reply(10, rcode=2)
    request(11)
    reply(11, rcode=2)
    resolver(1500)
    request(12, "cancel.test")
    wait_for(lambda: sum(probe.values("waiting")) == 1)
    assert intercept(enable=False) == 0
    wait_for(lambda: sum(probe.values("waiting")) == 0)
    assert pool(enable=False) == 0
    assert not api.mihomo_dns_intercept_dump() and not api.mihomo_fakeip_dump()
    assert sum(probe.values("intercepted")) == 12
    assert sum(probe.values("replies")) == 11

    def gauge(field):
        return sum(
            sum(row) for row in probe.segment.get_counter(f"/mihomo/fakeip/{field}")
        )

    wait_for(lambda: gauge("slot_bytes") == 0)
    assert gauge("name_bytes") == 0
    assert pool(whitelist=True, patterns=("*.test",), fallback=True, grace=1) == 0
    assert intercept() == 0
    request(13, "allowed.test")
    reply(13)
    request(14, "full.test")
    request(15, "sub.allowed.test")
    wait_for(lambda: sum(probe.values("waiting")) == 2)
    resolver(900)
    reply(14, rcode=2)
    reply(15, rcode=2)
    assert gauge("full") == 4 and gauge("filtered") == 3
    time.sleep(1.1)
    assert cli("test mihomo mapping 101 198.18.0.4") == "allowed.test"
    wait_for(lambda: gauge("in_use") == 0)
    patterns = ("*", "time.*.com", "+.*.lab")
    assert pool(whitelist=True, patterns=patterns, capacity=8) == intercept() == 0
    for seq, domain in enumerate(("local", "TiMe.ntp.com", "a.b.lab"), 16):
        request(seq, domain)
        reply(seq, address=f"198.18.0.{seq - 12}")
    for seq, domain in enumerate(("local.test", "time.a.b.com", "time.com"), 19):
        request(seq, domain)
    wait_for(lambda: sum(probe.values("waiting")) == 3)
    resolver(950)
    for seq in range(19, 22):
        reply(seq, rcode=2)
    assert pool(enable=False) == 0
    wait_for(lambda: gauge("in_use") == 0)
    assert pool(prefix_len=15, capacity=131067, patterns=()) == intercept() == 0
    cold = gauge("slot_bytes")
    assert cold >= 16 * 131067 and gauge("name_bytes") == 0
    assert leases().next_cursor == 0
    # One timer tick can contain more than a frame of distinct expirations.
    batch = root / "batch.pcap"
    wrpcap(
        str(batch),
        [
            IP(src="192.0.2.2", dst="203.0.113.53")
            / UDP(sport=20000 + seq, dport=53)
            / DNS(id=seq, rd=1, qd=DNSQR(qname=f"batch{seq}.test"))
            for seq in range(512)
        ],
    )
    cli(
        f"packet-generator new {{ name batch limit 512 worker 0 "
        f"node ip4-input interface pg0 pcap {batch} }}"
    )
    cli("packet-generator enable-stream batch")
    wait_for(lambda: gauge("in_use") == 512)
    for start in range(0, 512, 64):
        page = leases(start)
        assert page.next_cursor == (start + 64) % 512
        assert [row.name for row in page.leases] == [
            f"batch{i}.test" for i in range(start, start + 64)
        ]
    names = gauge("name_bytes")
    assert names >= 512 * 254
    assert cli("test mihomo mapping 101 198.18.0.4") == "batch0.test"
    wait_for(lambda: gauge("in_use") == 0)
    assert gauge("name_bytes") == 0
    assert intercept(enable=False) == pool(enable=False) == 0
    assert gauge("slot_bytes") == 0
    assert pool(capacity=2049, grace=1) == 0
    last = lease(2048, "restored.test", 1250)
    assert restore() < 0
    assert restore(*(lease(i, f"row{i}.test") for i in range(65))) < 0
    for bad in (
        lease(-1, "reserved.test"),
        lease(2049, "outside.test"),
        lease(0, "expired.test", 0),
        lease(0, "long.test", 2001),
        lease(0, "skip.real.test"),
        lease(0, ""),
        lease(0, "a" * 253),
        lease(0, "hidden.test\x00extra"),
        lease(0, "UPPER.test"),
        lease(0, "dot.test."),
        lease(0, "bad..test"),
        lease(0, "restored.test"),
        lease(2048, "duplicate.test"),
    ):
        assert restore(last, bad) < 0
        assert not leases().count and not gauge("name_bytes")
    assert restore(last) == 0
    for start in (0, 1024):
        page = leases(start)
        assert page.next_cursor == start + 1024 and not page.count
    page = leases(2048)
    (row,) = page.leases
    assert not page.next_cursor and str(row.address) == last["address"]
    assert row.name == last["name"] and 1000 < row.remaining_ms <= 1250
    assert api.mihomo_fakeip_leases_get(table_id=101, cursor=2049).retval < 0
    time.sleep(0.05)
    assert restore(last) == 0
    assert leases(2048).leases[0].remaining_ms < row.remaining_ms
    for conflict in (lease(2048, "taken.test"), lease(1, "restored.test")):
        assert restore(lease(0, "new.test"), conflict) == -116
        assert not leases().count and gauge("in_use") == 1
    assert cli(f"test mihomo mapping 101 {last['address']}") == last["name"]
    # Unlink an interior slot, the free-list head and its new successor.
    rows = [lease(i, f"row{i}.test") for i in reversed(range(64))]
    maximum = ("a" * 63 + ".") * 3 + "b" * 61
    rows[-1] = lease(0, maximum)
    assert restore(*rows) == 0
    page = leases()
    assert page.count == 64 and page.next_cursor == 64
    assert page.leases[0].name == maximum
    assert cli("test mihomo mapping hold 101 198.18.0.4") == maximum
    assert cli("test mihomo mapping name") == maximum
    cli("test mihomo mapping release")
    assert intercept() == 0
    renewed = gauge("renewed")
    request(600, "Restored.Test", worker=peer)
    wait_for(lambda: gauge("renewed") == renewed + 1)
    assert leases(2048).leases[0].remaining_ms > row.remaining_ms
    reply(600, last["address"])
    request(601, "fresh.test")
    wait_for(lambda: gauge("in_use") == 66)
    reply(601, "198.18.0.68")
    wait_for(lambda: gauge("in_use") == 0)
    assert not leases().next_cursor and not gauge("name_bytes")
    assert restore(lease(0, "a", 250)) == 0
    page = leases()
    assert not page.next_cursor and page.count == 1
    assert page.leases[0].name == "a" and 0 < page.leases[0].remaining_ms <= 250
    wait_for(lambda: gauge("in_use") == 0)
    assert not gauge("name_bytes")
    assert intercept(enable=False) == pool(enable=False) == 0
    assert gauge("slot_bytes") == 0
    print(f"/15 slot + page directory {cold} bytes, 512 names {names} bytes")
    print(
        f"{workers} workers: leases, references, reload, bypass, cache and timeout passed"
    )


if __name__ == "__main__":
    main(check_intercept)
