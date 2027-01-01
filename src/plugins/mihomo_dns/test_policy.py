#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Policy routing, cache isolation and fallback on the no-pci DNS PG harness."""

from scapy.all import DNS, DNSRR, IP, UDP, rdpcap, wrpcap
from test_resolver import main, wait_for


def check_policy(client, root, workers, probe):
    api = client.api

    def cli(command):
        reply = api.cli_inband(cmd=command)
        assert not reply.retval, reply

    def gauge(name):
        probe.segment.refresh()
        return probe.segment.get_counter(f"/mihomo/dns/{name}")

    cli("session enable")
    cli("create packet-generator interface pg0")
    cli("set int ip address pg0 192.0.2.1/24")
    cli("set int state pg0 up")
    cli("set ip neighbor pg0 192.0.2.53 02:00:00:00:00:53 static")
    capture = root / "queries.pcap"
    cli(f"packet-generator capture pg0 pcap {capture}")
    endpoints = [
        dict(
            resolver_id=i,
            timeout_ms=1200,
            endpoint=dict(server="192.0.2.53", port=5300 + i),
        )
        for i in range(6)
    ]
    endpoints += [{}] * (64 - len(endpoints))
    rules = [
        dict(kind=2, fallback=True, pattern="backup.test"),
        dict(kind=1, resolver_id=5, pattern="pin.backup.test"),
        dict(kind=4, resolver_id=5, pattern="child.test"),
        dict(kind=3, resolver_id=5, pattern="sub.test"),
        dict(kind=2, resolver_id=5, pattern="both.test"),
        dict(kind=5, fallback=True, prefix="203.0.113.0/24"),
    ]

    def replace(follow=True, fallback=4, geo_count=0):
        return api.mihomo_dns_policy_replace(
            capacity=64, normal_id=1, direct_id=2, direct_follow=follow,
            fallback_id=fallback, endpoint_count=6, endpoints=endpoints,
            count=len(rules), rules=rules, geo_count=geo_count,
        ).retval

    def lookup(name, group=1, poll=False):
        result = probe.resolve(name, resolver_id=group, lookup_only=poll)
        assert result.retval == 0, result
        return result

    seen = 0

    def query(group):
        nonlocal seen
        wait_for(lambda: capture.exists() and capture.stat().st_size > 24 and
                 len(rdpcap(str(capture))) > seen)
        q = rdpcap(str(capture))[seen]
        seen += 1
        assert q[UDP].dport == 5300 + group, q.summary()
        return q

    def respond(group, addresses=("192.0.2.8",), rcode=0):
        q = query(group)
        dns = DNS(bytes(q[UDP].payload))
        records = [
            DNSRR(rrname=dns.qd.qname, ttl=60, rdata=a) for a in addresses
        ]
        path = root / f"reply{seen}.pcap"
        wrpcap(str(path), [IP(src=q[IP].dst, dst=q[IP].src)
                / UDP(sport=q[UDP].dport, dport=q[UDP].sport)
                / DNS(id=dns.id, qr=1, qd=dns.qd, ancount=len(records), rcode=rcode)
                / b"".join(bytes(rr) for rr in records)])
        cli(f"packet-generator new {{ name r{seen} limit 1 worker {int(bool(workers))} "
            f"node ip4-input interface pg0 pcap {path} }}")
        cli(f"packet-generator enable-stream r{seen}")

    def verify(name, group, route, answer="192.0.2.8"):
        assert lookup(name, group).state == 1
        respond(route, [answer])
        wait_for(lambda: lookup(name, group, True).address == answer)

    assert replace() == 0
    initial = api.mihomo_dns_policy_get()
    assert initial.endpoint_count == 6 and initial.count == len(rules)
    assert [r.pattern for r in initial.rules[:-1]] == [r["pattern"] for r in rules[:-1]]
    assert str(initial.rules[-1].prefix) == "203.0.113.0/24"
    assert replace(fallback=7) < 0
    assert replace() == 0
    assert api.mihomo_dns_policy_get().rules == initial.rules
    verify("pin.backup.test", 1, 5, "203.0.113.1")
    verify("pin.backup.test", 2, 5, "203.0.113.2")
    verify("pin.backup.test", 0, 0)
    verify("pin.backup.test", 3, 3)
    assert lookup("PIN.BACKUP.TEST.", 1).address == "203.0.113.1"
    verify("backup.test", 1, 4)
    verify("a.child.test", 1, 5)
    verify("a.b.child.test", 1, 1)
    verify("sub.test", 1, 1)
    verify("a.b.sub.test", 1, 5)
    verify("both.test", 1, 5)
    verify("a.both.test", 1, 5)
    for name, addresses, rcode in (
        ("filter.test", ["192.0.2.7", "203.0.113.2"], 0),
        ("nx.test", [], 3),
        ("empty.test", [], 0),
        ("failed.test", [], 2),
    ):
        assert lookup(name).state == 1
        respond(1, addresses, rcode)
        respond(4)
        wait_for(lambda: lookup(name, poll=True).address == "192.0.2.8")
    assert lookup("timeout.test").state == 1
    query(1)
    respond(4)
    wait_for(lambda: lookup("timeout.test", poll=True).state == 2)
    assert lookup("pending.test").state == 1
    query(1)
    assert replace(follow=False) == 0
    assert lookup("pending.test", poll=True).state == 0
    verify("pin.backup.test", 2, 2, "203.0.113.42")
    assert not api.mihomo_dns_geo_append(offset=0, count=1, prefixes=["192.0.2.0/24"]).retval
    assert gauge("staged-prefixes") == 1
    endpoints[5]["resolver_id"] = 8
    assert replace(geo_count=1) < 0
    endpoints[5]["resolver_id"] = 5
    assert gauge("staged-prefixes") == 0
    assert replace(geo_count=1) < 0
    assert not api.mihomo_dns_geo_append(offset=0, count=1, prefixes=["192.0.2.0/24"]).retval
    assert replace(geo_count=1) == 0
    assert gauge("geo-prefixes") == 1
    assert api.mihomo_dns_geo_get(offset=0).retval < 0
    snap = api.mihomo_dns_policy_get()
    assert snap.geo_count == 1
    assert api.mihomo_dns_geo_get(offset=0).count == 1
    verify("inside.test", 1, 1)
    assert lookup("outside.test").state == 1
    respond(1, ["198.51.100.2"])
    respond(4)
    wait_for(lambda: lookup("outside.test", poll=True).state == 2)
    assert sum(probe.values("fallback_queries")) == 7
    page = [dict(kind=1, resolver_id=3, pattern=f"host{i}.test") for i in range(96)]
    page[0]["pattern"] = ".".join(["A" * 63] * 3 + ["B" * 61])
    page[1] = dict(kind=4, resolver_id=3, pattern="child.test")
    page[2] = dict(kind=1, resolver_id=5, pattern="host95.test")
    tail = [
        dict(kind=6, resolver_id=5, pattern="a.b"),
        dict(kind=7, resolver_id=3, pattern=r"^node[0-9]+\.test$"),
        dict(kind=2, resolver_id=4, pattern="test"),
    ]

    def publish():
        return api.mihomo_dns_policy_replace(
            capacity=64,
            normal_id=1,
            direct_id=2,
            direct_follow=True,
            endpoint_count=6,
            endpoints=endpoints,
            staged_count=99,
            count=0,
            rules=[],
        ).retval

    def stage():
        assert not api.mihomo_dns_rules_append(offset=0, count=96, rules=page).retval
        assert not api.mihomo_dns_rules_append(offset=96, count=3, rules=tail).retval

    stage()
    result = publish()
    patterns = result != -126  # VNET_API_ERROR_UNSUPPORTED without Hyperscan
    if not patterns:
        assert api.mihomo_dns_policy_get().count == len(rules)
        tail[0] = dict(kind=1, resolver_id=5, pattern="a.b.test")
        tail[1] = dict(kind=1, resolver_id=3, pattern="node42.test")
        stage()
        result = publish()
    assert result == 0, result
    assert api.mihomo_dns_rules_get(offset=0).retval < 0
    snap = api.mihomo_dns_policy_get()
    assert snap.staged_count == 99 and snap.count == 0
    first = api.mihomo_dns_rules_get(offset=0).rules
    assert [r.pattern for r in first] == [r["pattern"].lower() for r in page]
    assert first[2].resolver_id == 5 and first[95].resolver_id == 3
    assert [r.pattern for r in api.mihomo_dns_rules_get(offset=96).rules] == [
        r["pattern"] for r in tail
    ]
    verify("host95.test", 1, 5)
    verify("a.b.test", 2, 5)
    verify("axb.test", 1, 4)
    verify("node42.test", 1, 3)
    # Equal-length edits preserve every offset but must invalidate the snapshot.
    for rule, pattern in [
        (page[1], "other.test"),
        (page[3], "edit3.test"),
        (tail[0], "b.c" if patterns else "b.c.test"),
    ]:
        rule["pattern"] = pattern
        stage()
        assert publish() == 0
        assert api.mihomo_dns_rules_get(offset=0).retval < 0
        assert api.mihomo_dns_policy_get().staged_count == 99
    assert api.mihomo_dns_rules_get(offset=1).rules[0].pattern == "other.test"
    assert api.mihomo_dns_rules_get(offset=3).rules[0].pattern == "edit3.test"
    assert api.mihomo_dns_rules_get(offset=96).rules[0].pattern == tail[0]["pattern"]
    previous = tail[1]["pattern"]
    tail[1] = dict(kind=7, resolver_id=3, pattern="[")
    stage()
    assert publish() < 0
    assert api.mihomo_dns_rules_get(offset=96).rules[1].pattern == previous
    assert not api.mihomo_dns_config(enable=False).retval
    assert api.mihomo_dns_rules_get(offset=0).retval < 0
    assert gauge("geo-prefixes") == 0
    assert api.mihomo_dns_policy_get().count == 0
    assert probe.stats().pending == probe.stats().in_use == 0


if __name__ == "__main__":
    main(check_policy)
