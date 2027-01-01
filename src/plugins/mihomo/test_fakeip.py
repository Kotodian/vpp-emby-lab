#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run with test_flow.py's build, plus mihomo_dns and Scapy."""

import tempfile
import time
from pathlib import Path

from scapy.all import DNS, DNSQR, DNSRR, IP, TCP, UDP, Ether, rdpcap, wrpcap

from test_flow import main


def check_fakeip(api, workers, capacity, ruleset=None):
    def cli(command):
        result = api.cli_inband(cmd=command)
        assert result.retval == 0, (command, result)
        return result.reply

    def check(reply):
        assert reply.retval == 0, reply

    cli("session enable")
    cli("ip table add 101")
    cli("sfdp tenant add 101 context 101")
    for direction in ("forward", "reverse"):
        cli(
            f"set sfdp services tenant 101 sfdp-l4-lifecycle mihomo-output-ip4 {direction}"
        )
    for group, action in (("allow", 1), ("deny", 2)):
        check(api.mihomo_group_add_del(is_add=True, name=group))
        check(api.mihomo_outbound_add_del(is_add=True, name=group, action=action))
        check(api.mihomo_group_member_add_del(is_add=True, group=group, outbound=group))
        check(api.mihomo_group_select(group=group, outbound=group))

    def rule(prefix, group):
        return api.mihomo_fib_rule_add_del(
            is_add=True, table_id=101, group=group, prefix=prefix
        )

    check(rule("0.0.0.0/0", "deny"))
    check(rule("203.0.113.9/32", "allow"))
    client = "192.0.2.2"
    server = "203.0.113.9"
    upstream = "203.0.113.53"
    peer = "02:00:00:00:02:02"
    for i, addr in enumerate(("192.0.2.1", "203.0.113.1", "192.0.2.1")):
        cli(f"create packet-generator interface pg{i}")
        if not i:
            cli("set int ip table pg0 101")
        cli(f"set int ip address pg{i} {addr}/24")
        cli(f"set int state pg{i} up")
    for i, addr in ((0, client), (1, server), (1, upstream), (2, client)):
        cli(f"set ip neighbor pg{i} {addr} {peer} static")
    cli("ip route add 0.0.0.0/0 via 203.0.113.9 pg1")
    interfaces = {i.interface_name: i for i in api.sw_interface_dump()}
    check(
        api.mihomo_dns_config(
            enable=True, server=upstream, capacity=32, timeout_ms=1500
        )
    )
    pool = dict(table_id=101, base="198.18.0.0", prefix_len=16, capacity=160, ttl=30)
    check(api.mihomo_fakeip_config(enable=True, pool=pool, filters=[], count=0))
    assert "mihomo-fakeip-dpo" in cli("show ip fib table 101 198.18.0.4")
    assert rule("198.18.0.4/32", "allow").retval < 0
    check(
        api.mihomo_dns_intercept(
            enable=True,
            sw_if_index=interfaces["pg0"].sw_if_index,
            table_id=101,
            fakeip=True,
        )
    )

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for i in range(3):
            cli(f"packet-generator capture pg{i} pcap {root}/{i}.pcap")
        serial = 0

        def send(packet, interface=0, worker=0):
            nonlocal serial
            serial += 1
            mac = str(interfaces[f"pg{interface}"].l2_address)
            path = root / f"input{serial}.pcap"
            burst = packet if isinstance(packet, list) else [packet]
            wrpcap(str(path), [Ether(src=peer, dst=mac) / pkt for pkt in burst])
            cli(
                f"packet-generator new {{ name s{serial} limit {len(burst)} worker {worker} "
                f"interface pg{interface} pcap {path} }}"
            )
            cli(f"packet-generator enable-stream s{serial}")

        def packets(i):
            path = root / f"{i}.pcap"
            return (
                rdpcap(str(path)) if path.exists() and path.stat().st_size > 24 else []
            )

        def receive(i, match):
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                for packet in packets(i):
                    if IP in packet and match(packet[IP]):
                        return packet[IP]
                time.sleep(0.01)
            raise AssertionError((i, cli("show errors"), cli("show mihomo flows")))

        def allocate(name, ident):
            send(
                IP(src=client, dst="192.0.2.1")
                / UDP(sport=13579, dport=53)
                / DNS(id=ident, rd=1, qd=DNSQR(qname=name))
            )
            reply = receive(0, lambda p: DNS in p and p[DNS].id == ident)
            return reply[DNS].an.rdata

        def answer(name, address, previous_id=None, compress=False):
            query = receive(
                1,
                lambda p: DNS in p
                and p[DNS].qd.qname == name.encode() + b"."
                and p[DNS].id != previous_id,
            )
            send(
                IP(src=upstream, dst=query.src)
                / UDP(sport=53, dport=query[UDP].sport)
                / DNS(
                    id=query[DNS].id,
                    qr=1,
                    rd=1,
                    ra=1,
                    qd=query[DNS].qd,
                    an=DNSRR(
                        rrname=b"\xc0\x0c" if compress else name, ttl=30, rdata=address
                    ),
                ),
                interface=1,
            )

        def checksums(ip, proto):
            copy = ip.copy()
            del copy.chksum
            del copy[proto].chksum
            rebuilt = IP(bytes(copy))
            assert ip.chksum == rebuilt.chksum
            assert ip[proto].chksum == rebuilt[proto].chksum

        def verify_trace():
            trace = cli("show trace")
            assert "mihomo-rule-ip4" in trace and "mihomo-fakeip-resume" in trace, trace
            cli("clear trace")

        cli("trace add pg-input 50")
        for ident, proto in enumerate((UDP, UDP, TCP), 1):
            name = f"host{ident}.example"
            fake = allocate(name, ident)
            flags = dict(flags="S", seq=100) if proto is TCP else {}
            send(
                IP(src=client, dst=fake, id=ident)
                / proto(sport=4321, dport=443, **flags)
            )
            answer(name, server)
            out = receive(1, lambda p: proto in p and p.dst == server and p.id == ident)
            checksums(out, proto)
            port = out[proto].sport
            assert (port != 4321) == (ident == 2)
            flags = dict(flags="SA", seq=200, ack=101) if proto is TCP else {}
            send(
                IP(src=server, dst=client, id=ident)
                / proto(sport=443, dport=port, **flags),
                worker=int(bool(workers)),
            )
            back = receive(2, lambda p: proto in p and p.src == fake and p.id == ident)
            assert back[proto].dport == 4321
            checksums(back, proto)

        verify_trace()
        page = api.mihomo_connections_get(table_id=101, cursor=0)
        assert page.retval == 0 and page.count == 3
        assert page.upload_total == page.download_total == 96
        for row in page.connections:
            assert row.upload == row.download == (40 if row.protocol == 6 else 28)
            assert str(row.source) == client and row.source_port == 4321
            assert row.host in ("host1.example", "host2.example", "host3.example")
            assert row.outbound == "allow"
        if ruleset:
            for prefix in ("0.0.0.0/0", server + "/32"):
                check(api.mihomo_fib_rule_add_del(is_add=False, table_id=101, prefix=prefix))
            ruleset(allocate, send, answer, receive, packets)
            return
        cli("trace add pg-input 50")
        # The no-resolve /32 projected into the FIB must be skipped before
        # DNS. The later /24 still wins after the resolver completes.
        keys = [
            dict(kind=2, pattern="example", group="deny"),
            dict(kind=1, pattern="host1.example", group="allow"),
            dict(kind=3, pattern="host2.", group="allow"),
            dict(kind=4, pattern=r"^host[3]\.example$", group="allow"),
        ]
        # Reordering keeps the compiled set. IDs from the original
        # database must resolve after that table has been released.
        check(api.mihomo_domain_table_replace(
            domain_table_id=8, count=4, entries=list(reversed(keys))
        ))
        check(api.mihomo_domain_table_replace(domain_table_id=9, count=4, entries=keys))
        check(api.mihomo_domain_table_replace(domain_table_id=8, count=0, entries=[]))

        def bind(order):
            check(api.mihomo_domain_policy_replace(
                table_id=101, domain_table_id=9, count=len(order), entries=order
            ))

        def domain(i):
            return dict(kind=keys[i]["kind"], domain_index=i, prefix="0.0.0.0/0", group="")

        def action(kind, group, prefix="0.0.0.0/0"):
            return dict(kind=kind, group=group, prefix=prefix, domain_index=0)

        fallback = action(7, "deny")
        bind([domain(1), domain(2), domain(3), domain(0), fallback])
        # One burst includes an uncached DNS waiter, an existing flow,
        # a suffix reject and a partial final batch of new flows.
        addresses = [allocate(f"host{i}.example", 10 + i) for i in (1, 2, 3)]
        blocked = allocate("blocked.example", 16)
        pending = allocate("host2.pending", 18)
        burst = [
            IP(src=client, dst=addr, id=101 + i) / UDP(sport=5001 + i, dport=443)
            for i, addr in enumerate(addresses * 2)
        ]
        burst.insert(1, IP(src=client, dst=pending, id=107) / UDP(sport=5007, dport=443))
        burst.insert(3, IP(src=client, dst=blocked, id=108) / UDP(sport=5100, dport=443))
        burst.insert(4, IP(src=client, dst=addresses[0], id=109) / UDP(sport=4321, dport=443))
        burst.append(IP(src=client, dst=addresses[1], id=113) / UDP(sport=5013, dport=443))
        send(burst)
        receive(1, lambda p: p.dst == server and p.id == 113)
        ids = [p[IP].id for p in packets(1) if IP in p and p[IP].dst == server and p[IP].id >= 101]
        assert [i for i in ids if i != 109] == [101, 102, 103, 104, 105, 106, 113], ids
        assert ids.count(109) == 1
        answer("host2.pending", server)
        receive(1, lambda p: p.dst == server and p.id == 107)

        verify_trace()
        bind([domain(0), domain(1), fallback])
        addr = allocate("host1.example", 15)
        send(IP(src=client, dst=addr, id=110) / UDP(sport=5001, dport=443))
        receive(1, lambda p: p.dst == server and p.id == 110)
        time.sleep(0.05)
        assert "outbound deny refs 1" in cli("show mihomo flows")
        assert not any(DNS in p and p[DNS].qd.qname == b"blocked.example." for p in packets(1))

        check(rule("203.0.113.9/32", "deny"))
        check(rule("203.0.113.0/24", "allow"))
        bind([action(6, "deny", server + "/32"), action(5, "allow", "203.0.113.0/24"),
              domain(0), fallback])
        send(IP(src=client, dst=blocked, id=111) / UDP(sport=5101, dport=443))
        answer("blocked.example", server)
        receive(1, lambda p: p.dst == server and p.id == 111)
        delayed = allocate("late.example", 17)
        send(IP(src=client, dst=delayed, id=112) / UDP(sport=5102, dport=443))
        receive(1, lambda p: DNS in p and p[DNS].qd.qname == b"late.example.")
        bind([domain(0), fallback])
        answer("late.example", server)
        time.sleep(0.05)
        assert not any(IP in p and p[IP].id == 112 and p[IP].dst == server for p in packets(1))
        # The stale completion was discarded. Retry under the current policy.
        # The independently installed /32 is absent from this policy.
        # Its /24 ancestor still has a higher priority than the deny rule.
        bind([action(5, "allow", "203.0.113.0/24"), domain(0), fallback])
        send(IP(src=client, dst=delayed, id=114) / UDP(sport=5102, dport=443))
        receive(1, lambda p: p.dst == server and p.id == 114)
        bind([])
        check(api.mihomo_domain_table_replace(domain_table_id=9, count=0, entries=[]))
        check(api.mihomo_fib_rule_add_del(is_add=False, table_id=101, prefix="203.0.113.0/24"))

        check(rule("203.0.113.9/32", "deny"))
        send(
            IP(src=client, dst=fake, id=40)
            / TCP(sport=4321, dport=443, flags="A", seq=101, ack=201)
        )
        receive(1, lambda p: TCP in p and p.dst == server and p.id == 40)
        fake = allocate("reject.example", 4)
        send(IP(src=client, dst=fake) / UDP(sport=4322, dport=443))
        answer("reject.example", "203.0.113.10")
        time.sleep(0.1)
        assert "outbound deny refs 2" in cli("show mihomo flows")
        assert (
            api.mihomo_fakeip_config(
                enable=False, pool=pool, filters=[], count=0
            ).retval
            < 0
        )
        assert all(p[IP].dst in (server, upstream) for p in packets(1) if IP in p)
        # Place the final separator on either side of each SIMD boundary.
        # A suffix hit must reject before the resolver sees the name.
        keys = [dict(kind=2, pattern="example", group="deny")]
        check(api.mihomo_domain_table_replace(domain_table_id=9, count=1, entries=keys))
        bind([domain(0), action(7, "allow")])
        labels = ["a" * n for n in (15, 16, 17, 31, 32, 33, 63)]
        labels += ["a." + "b" * n for n in (62, 63)]
        labels.append(("c" * 63 + ".") * 3 + "d" * 53)
        for i, label in enumerate(labels):
            addr = allocate(label + ".example", 100 + i)
            send(IP(src=client, dst=addr) / UDP(sport=5200 + i, dport=443))
        time.sleep(0.05)
        assert f"outbound deny refs {2 + len(labels)}" in cli("show mihomo flows")
        addr = allocate("badexample", 120)
        send(IP(src=client, dst=addr, id=120) / UDP(sport=5300, dport=443))
        answer("badexample", server)
        receive(1, lambda p: p.dst == server and p.id == 120)
        bind([])
        check(api.mihomo_domain_table_replace(domain_table_id=9, count=0, entries=[]))

        # Keep one flow past the mapping lease. A different tuple cannot
        # acquire the expired slot even though the resolver still caches it.
        check(rule("203.0.113.9/32", "allow"))
        pool["ttl"] = 1
        check(api.mihomo_fakeip_config(enable=True, pool=pool, filters=[], count=0))
        leased = allocate("lease.example", 5)
        send(IP(src=client, dst=leased, id=50) / UDP(sport=4500, dport=443))
        answer("lease.example", server)
        receive(1, lambda p: p.dst == server and p.id == 50)
        time.sleep(1.1)
        send(IP(src=client, dst=leased, id=51) / UDP(sport=4500, dport=443))
        receive(1, lambda p: p.dst == server and p.id == 51)
        send(IP(src=client, dst=leased, id=52) / UDP(sport=4501, dport=443))
        # A pinned, expired lease rejects new flows until DNS renews it.
        time.sleep(0.05)
        assert allocate("lease.example", 9) == leased
        send(IP(src=client, dst=leased, id=58) / UDP(sport=4501, dport=443))
        receive(1, lambda p: p.dst == server and p.id == 58)

        # A failed first lookup keeps one lease until SFDP drain. After
        # expiry only the original tuple can resolve the pinned name again.
        retry = allocate("retry.example", 8)

        def retry_packet(ident, sport=4502):
            return IP(src=client, dst=retry, id=ident) / UDP(sport=sport, dport=443)

        send(retry_packet(53))
        first = receive(1, lambda p: DNS in p and p[DNS].qd.qname == b"retry.example.")
        time.sleep(1.7)  # 1 s lease and 1.5 s lookup deadline
        send([retry_packet(54, 4503), retry_packet(55), retry_packet(56)])
        answer("retry.example", server, first[DNS].id)
        receive(1, lambda p: p.dst == server and p.id == 55)
        send(retry_packet(57))
        receive(1, lambda p: p.dst == server and p.id == 57)

        # Drain with a live DNS waiter and allow its late reply after
        # reconfiguration. The old buffer must never be forwarded.
        pool["ttl"] = 30
        check(api.mihomo_fakeip_config(enable=True, pool=pool, filters=[], count=0))
        cancelled = allocate("cancel.example", 6)
        send(IP(src=client, dst=cancelled, id=60) / UDP(sport=4600, dport=443))
        receive(1, lambda p: DNS in p and p[DNS].qd.qname == b"cancel.example.")
        check(api.sfdp_tenant_drain(tenant_id=101, context_id=101))
        check(api.mihomo_fakeip_config(enable=False, pool=pool, filters=[], count=0))
        check(rule("0.0.0.0/0", "allow"))
        send(IP(src=client, dst=cancelled, id=61) / UDP(sport=4601, dport=443))
        time.sleep(0.05)
        assert "Reserved Fake-IP destination" in cli("show errors")
        check(api.mihomo_fakeip_config(enable=True, pool=pool, filters=[], count=0))
        assert allocate("cancel.example", 7) == cancelled
        send(IP(src=client, dst=cancelled, id=62) / UDP(sport=4602, dport=443))
        answer("cancel.example", server)
        receive(1, lambda p: p.dst == server and p.id == 62)
        assert not any(
            p[IP].id in (52, 53, 54, 56, 60, 61)
            for p in packets(1)
            if IP in p and p[IP].dst != upstream
        )
        # Two 253-byte names collide in both the frame and owner caches.
        # Warm both answers so a mistaken allow cannot hide behind DNS.
        prefix = ("a" * 63 + ".") * 3 + "b" * 52
        first, alias = "198.18.0.35", "198.18.0.163"
        leases = [
            dict(address=first, name=prefix + "a.example", remaining_ms=30000),
            dict(address=alias, name=prefix + "b.example", remaining_ms=30000),
        ]
        check(api.mihomo_fakeip_restore(table_id=101, count=2, leases=leases))
        for i, lease in enumerate(leases, 700):
            send(
                IP(src=client, dst=lease["address"], id=i)
                / UDP(sport=6000 + i, dport=80)
            )
            answer(lease["name"], server, compress=True)
            receive(1, lambda p: p.dst == server and p.id == i)
        keys = [
            dict(kind=1, pattern=leases[0]["name"], group="allow"),
            dict(kind=2, pattern="example", group="deny"),
        ]
        check(api.mihomo_domain_table_replace(domain_table_id=9, count=2, entries=keys))
        deny_port = dict(action(9, "deny"), domain_index=443 * 65537)
        bind([deny_port, domain(0), domain(1), fallback])
        # First batch fills the cache, second hits it, third mixes aliases.
        burst = []
        for i in range(12):
            dst = alias if i in (8, 10) else first
            port = 443 if i in (5, 7, 9) else 80
            burst.append(
                IP(src=client, dst=dst, id=710 + i) / UDP(sport=7100 + i, dport=port)
            )
        send(burst)
        receive(1, lambda p: p.dst == server and p.id == 721)
        ids = [
            p[IP].id
            for p in packets(1)
            if IP in p and p[IP].dst == server and p[IP].id >= 710
        ]
        assert ids == [710, 711, 712, 713, 714, 716, 721], ids

        def connections():
            page = api.mihomo_connections_get(table_id=101, cursor=0)
            check(page)
            return {c.source_port: c for c in page.connections}

        def close_flows(rows):
            for c in rows:
                check(api.mihomo_connections_close(table_id=101, id=c.id))
            deadline = time.monotonic() + 2
            while True:
                live = connections()
                if all(c.source_port not in live for c in rows):
                    return live
                assert time.monotonic() < deadline, live
                time.sleep(0.01)

        # Free the shared pin while independent collision pins remain.
        live = close_flows([connections()[6700]])
        assert live[7100].host == leases[0]["name"]
        assert live[6701].host == leases[1]["name"]
        close_flows([c for c in live.values() if c.host == leases[0]["name"]])
        bind([])
        # The alias now acquires the vacant owner slot. Releasing its older
        # independent pin must not consume the new shared reference.
        send(IP(src=client, dst=alias, id=722) / UDP(sport=7122, dport=80))
        receive(1, lambda p: p.dst == server and p.id == 722)
        live = close_flows([connections()[6701]])
        assert live[7122].host == leases[1]["name"]
        check(api.mihomo_domain_table_replace(domain_table_id=9, count=0, entries=[]))
        check(api.sfdp_tenant_drain(tenant_id=101, context_id=101))
        check(
            api.mihomo_dns_intercept(
                enable=False, sw_if_index=interfaces["pg0"].sw_if_index
            )
        )
        check(api.mihomo_fakeip_config(enable=False, pool=pool, filters=[], count=0))
        for prefix in ("0.0.0.0/0", "203.0.113.9/32"):
            check(
                api.mihomo_fib_rule_add_del(is_add=False, table_id=101, prefix=prefix)
            )
        cli("set int ip address pg0 192.0.2.1/24 del")
        cli("set int ip table pg0 0")
        cli("ip table del 101")
        assert not any(entry.table.table_id == 101 for entry in api.ip_table_dump())


if __name__ == "__main__":
    main(check_fakeip, "plugin mihomo_dns_plugin.so { enable }", __doc__)
