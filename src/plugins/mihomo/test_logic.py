#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Ordered logic over real and Fake-IP destinations. Run like test_fakeip.py."""

import time

from scapy.all import DNS, IP, TCP, UDP

from test_fakeip import check_fakeip
from test_flow import main
from test_ruleset import ok, row


def check_logic(api, workers, capacity):
    def publish(policy, keys=(), valid=True):
        ok(api.mihomo_ruleset_get(table_id=101))
        handle = ok(
            api.mihomo_ruleset_begin(
                table_id=101,
                domain_table_id=101 if policy else 0,
                domain_count=len(keys),
                policy_count=len(policy),
                fib_count=int(bool(policy)),
            )
        ).handle
        for stream, rows in enumerate(
            (keys, policy, [row(5, "allow")] if policy else []), 1
        ):
            for offset in range(0, len(rows), 32):
                page = rows[offset : offset + 32]
                ok(
                    api.mihomo_ruleset_append(
                        handle=handle,
                        stream_id=stream,
                        offset=offset,
                        count=len(page),
                        entries=list(page),
                    )
                )
        reply = api.mihomo_ruleset_commit(handle=handle)
        assert (reply.retval == 0) == valid, reply

    def run(allocate, send, answer, receive, packets):
        server = "203.0.113.9"
        reject = [row(11, "deny", index=2), row(8, index=17), row(9, index=443 * 65537)]
        allowed = [
            row(12, "allow", index=2),
            row(10, index=(4000 << 16) | 4001),
            row(8, index=6),
        ]
        outside = [
            row(13, "deny", index=1),
            row(14, index=2),
            row(6, prefix="203.0.113.0/24"),
            row(6, prefix="10.0.0.0/8"),
        ]
        policy = reject + allowed + outside + [row(7, "allow")]
        publish(policy)
        publish([row(13, "allow", index=2), *policy], valid=False)
        publish([row(11, "allow", index=2), row(8, index=6)], valid=False)
        assert ok(api.mihomo_ruleset_get(table_id=101)).policy_count == len(policy)

        def packet(ident, sport, port=443, dst=server, proto=UDP):
            return IP(src="192.0.2.2", dst=dst, id=ident) / proto(
                sport=sport, dport=port
            )

        send(
            [
                packet(10, 4000),
                packet(11, 4001, 80),
                packet(12, 4010, 80),
                packet(13, 4011, 80, "198.51.100.5"),
                packet(14, 4012, proto=TCP),
            ]
        )
        for ident in (11, 12, 14):
            receive(1, lambda p: p.id == ident)
        publish([row(8, "allow", index=17), row(7, "deny")])
        send([packet(15, 4000), packet(16, 4100)])
        receive(1, lambda p: p.id == 16)
        assert not {10, 13, 15}.intersection(p[IP].id for p in packets(1) if IP in p)

        # An earlier TCP action must forward the SYN before sniffing.
        ports = dict(count=1, ports=[dict(first=443, last=443)] + [{}] * 15)
        config = dict(
            enable=True,
            parse_pure_ip=True,
            force_dns_mapping=True,
            timeout_ms=1000,
            max_bytes=8192,
            tls=ports,
            http=ports,
        )
        ok(api.mihomo_sniff_set(config=config))
        publish(
            [row(8, "allow", index=6), row(2), row(7, "deny")],
            [row(2, "deny", "example")],
        )
        send(packet(30, 4299, proto=TCP))
        receive(1, lambda p: p.id == 30 and p.dst == server)
        # A raw IP in the exclusion prefix must retain the forwarded SYN.
        filters = [
            dict(kind=3, prefix="203.0.113.0/24"),
            dict(kind=3, prefix="198.18.0.0/15"),
            dict(kind=2, pattern="force.*.example", prefix="0.0.0.0/0"),
        ]
        ok(api.mihomo_sniff_set(config=config, count=len(filters), filters=filters))
        publish([row(2), row(7, "allow")], [row(2, "deny", "example")])
        send(packet(35, 4310, proto=TCP))
        receive(1, lambda p: p.id == 35 and p.dst == server and p[TCP].flags == "S")

        # Restored Fake-IP names have no DstIP. Only force-domain can take
        # the SYN, even with force-dns-mapping and a synthetic prefix filter.
        ordinary = allocate("ordinary.example", 52)
        forced = allocate("force.media.example", 53)
        send(
            [
                packet(36, 4311, dst=ordinary, proto=TCP),
                packet(37, 4312, dst=forced, proto=TCP),
            ]
        )
        receive(2, lambda p: TCP in p and p.src == forced and p[TCP].flags == "SA")
        assert not any(
            TCP in p and p[IP].src == ordinary and p[TCP].flags == "SA"
            for p in packets(2)
        )
        ok(api.mihomo_sniff_set(config=dict(enable=False, http=ports, tls=ports)))

        # The greatest start below .9 is .8/32, covered by an earlier /24.
        ok(
            api.cli_inband(
                cmd="set ip neighbor pg1 203.0.113.7 02:00:00:00:02:02 static"
            )
        )
        prefixes = [row(5, prefix=f"10.0.0.{i}/32") for i in reversed(range(65))]
        prefixes.extend(
            [
                row(5, prefix="203.0.113.8/32"),
                row(5, prefix="203.0.113.0/24"),
                row(5, prefix="203.0.113.8/32"),
            ]
        )
        policy = [
            row(14, "deny", index=1),
            row(6, prefix="203.0.113.7/32"),
            row(14, "allow", index=len(prefixes)),
            *prefixes,
            row(7, "deny"),
        ]
        publish(policy)
        publish([row(14, "allow", index=2), row(5), row(6)], valid=False)
        send(
            [
                packet(31, 4300),
                packet(32, 4301, dst="203.0.113.7"),
                packet(33, 4302, dst="198.51.100.5"),
            ]
        )
        receive(1, lambda p: p.id == 31)
        publish([row(14, "allow", index=1), row(5), row(7, "deny")])
        send(packet(34, 4303))
        receive(1, lambda p: p.id == 34)
        assert not {32, 33}.intersection(p[IP].id for p in packets(1) if IP in p)

        name = "logic.example"
        fake = allocate(name, 51)
        publish(reject + outside + [row(7, "allow")])
        send([packet(20, 4200, dst=fake), packet(21, 4201, 80, fake)])
        time.sleep(0.1)
        assert not any(
            DNS in p and p[DNS].qd.qname == b"logic.example." for p in packets(1)
        )
        # Skip an unreachable resolving leaf. After a reached lookup,
        # subsequent no-resolve predicates can use its result.
        publish(
            [
                row(11, "deny", index=2),
                row(8, index=6),
                row(5, prefix="0.0.0.0/0"),
                row(11, "allow", index=3),
                row(2),
                row(14, index=1),
                row(5, prefix="203.0.113.0/24"),
                row(6, prefix=server + "/32"),
                row(7, "deny"),
            ],
            [row(2, "allow", "example")],
        )
        send(packet(22, 4202, 80, fake))
        answer(name, server)
        receive(1, lambda p: p.id == 22 and p.dst == server)
        publish([])
        assert not ok(api.mihomo_ruleset_get(table_id=101)).policy_count

    check_fakeip(api, workers, capacity, run)


if __name__ == "__main__":
    main(
        check_logic,
        "plugin mihomo_dns_plugin.so { enable } plugin mihomo_session_plugin.so { enable }",
    )
