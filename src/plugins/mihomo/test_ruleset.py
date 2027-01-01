#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Ordered ruleset socket and Fake-IP PG regression. Run as for test_fakeip.py."""

import time
from pathlib import Path

from scapy.all import IP, UDP
from vpp_papi.vpp_stats import VPPStats

from test_fakeip import check_fakeip
from test_flow import main


def ok(reply):
    assert reply.retval == 0, reply
    return reply


def row(kind, group="", pattern="", index=0, prefix="0.0.0.0/0"):
    return dict(
        kind=kind, group=group, pattern=pattern, domain_index=index, prefix=prefix
    )


def check_ruleset(api, workers, capacity, client, pid, runtime):
    stats = VPPStats(runtime + "/stats.sock")
    size = 100_000
    start = time.monotonic()

    def measure(label):
        nonlocal start
        now = time.monotonic()
        pss = Path(f"/proc/{pid}/smaps_rollup").read_text().split("Pss:")[1].split()[0]
        stats.connect()
        stats.refresh()
        counters = stats.dump(stats.ls("/mihomo/rules/"))
        heap = ok(api.cli_inband(cmd="show memory")).reply.splitlines()[:5]
        print(
            label,
            round(now - start, 4),
            "s",
            pss,
            "KiB PSS",
            counters,
            heap,
            flush=True,
        )
        if label in ("baseline", "commit", "clear"):
            print(ok(api.cli_inband(cmd="show fib memory")).reply, flush=True)
        start = time.monotonic()

    def get(**kwargs):
        return ok(api.mihomo_ruleset_get(table_id=101, **kwargs))

    def begin(n, m, f):
        get()
        return ok(
            api.mihomo_ruleset_begin(
                table_id=101,
                domain_table_id=101 if n else 0,
                domain_count=n,
                policy_count=m,
                fib_count=f,
            )
        ).handle

    def append(handle, stream, offset, rows=(), copy=0, count=0, delta=0):
        ok(
            api.mihomo_ruleset_append(
                handle=handle,
                stream_id=stream,
                offset=offset,
                copy_offset=copy,
                copy_count=count,
                domain_index_delta=delta,
                count=len(rows),
                entries=list(rows),
            )
        )

    def commit(handle):
        ok(api.mihomo_ruleset_commit(handle=handle))

    def run(allocate, send, answer, receive, packets):
        nonlocal api
        measure("baseline")
        handle = begin(size, size + 3, 2)
        for pos in range(0, size, 32):
            ids = range(pos, min(size, pos + 32))
            keys = [row(1, "deny", f"host{i}.example") for i in ids]
            if pos + len(keys) == size:
                keys[-2] = row(1, "allow", "large.example")
                keys[-1] = row(1, "deny", "large.example")
            append(handle, 1, pos, keys)
            append(handle, 2, pos, [row(1, index=i) for i in ids])
        append(
            handle,
            2,
            size,
            [
                row(6, "deny", prefix="203.0.113.9/32"),
                row(5, "allow", prefix="203.0.113.0/24"),
                row(7, "deny"),
            ],
        )
        append(handle, 3, 0, [row(5, "deny", prefix="203.0.113.9/32"), row(5, "deny")])
        measure("staged")
        commit(handle)
        measure("commit")
        summary = "show domain fib table 101 summary"
        assert "entries 2 " in ok(api.cli_inband(cmd=summary)).reply
        detail = ok(api.cli_inband(cmd="show domain fib table 101")).reply
        assert "[1] kind 1 large.example" in detail
        assert not list(api.mihomo_domain_table_dump())
        assert not list(api.mihomo_domain_policy_dump())
        assert not list(api.mihomo_rule_dump())
        assert api.mihomo_fib_rule_add_del(table_id=101, prefix="0.0.0.0/0").retval < 0
        current = get().domain_count
        assert get(stream_id=2, offset=65536, limit=1).entries[0].domain_index == 65536
        assert get(stream_id=1, offset=size - 1, limit=32).count == 1

        def packet(dst, ident, port=5100):
            send(IP(src="192.0.2.2", dst=dst, id=ident) / UDP(sport=port, dport=443))

        def forwarded(ident):
            receive(1, lambda ip: ip.dst == "203.0.113.9" and ip.id == ident)

        fake = allocate("large.example", 900)
        packet(fake, 901)
        answer("large.example", "203.0.113.9")
        forwarded(901)
        other = allocate("unmatched.example", 902)
        packet(other, 903, 5101)
        answer("unmatched.example", "203.0.113.9")
        forwarded(903)
        measure("PG DNS resume")

        def copy_all(handle):
            for stream, count in enumerate((size, size + 3, 2), 1):
                append(handle, stream, 0, count=count)

        handle = begin(size, size + 3, 2)
        copy_all(handle)
        commit(handle)
        assert get().domain_count == current
        measure("equivalent")
        handle = begin(size, size + 3, 2)
        assert api.mihomo_ruleset_commit(handle=handle).retval < 0
        handle = begin(1, 2, 0)
        assert (
            api.mihomo_ruleset_append(
                handle=handle,
                stream_id=1,
                offset=1,
                count=1,
                entries=[row(1, "deny", "bad.example")],
            ).retval
            < 0
        )
        assert api.mihomo_ruleset_abort(handle=handle).retval < 0
        handle = begin(1, 2, 0)
        ok(api.mihomo_ruleset_abort(handle=handle))
        handle = begin(1, 2, 0)
        append(handle, 1, 0, [row(4, "deny", "(bad")])
        append(handle, 2, 0, [row(4), row(7, "allow")])
        assert api.mihomo_ruleset_commit(handle=handle).retval < 0
        assert (
            api.mihomo_ruleset_begin(
                table_id=101,
                domain_table_id=101,
                domain_count=524288,
                policy_count=524288,
            ).retval
            < 0
        )
        assert get().domain_count == current
        stats.refresh()
        assert stats["/mihomo/rules/staging-bytes"] == 0
        assert stats["/mihomo/rules/allocation-failures"] > 0
        measure("rejected")
        handle = begin(size, size + 3, 2)
        append(handle, 1, 0, count=size)
        client.disconnect()
        client.connect("rules-reconnect")
        api = client.api
        assert get().domain_count == current
        stats.refresh()
        assert stats["/mihomo/rules/staging-bytes"] == 0
        measure("reconnect")
        handle = begin(size + 1, size + 4, 2)
        append(handle, 1, 0, [row(2, "deny", "example")])
        append(handle, 1, 1, count=size)
        append(handle, 2, 0, [row(2)])
        append(handle, 2, 1, count=size + 3, delta=1)
        append(handle, 3, 0, count=2)
        measure("head staged")
        commit(handle)
        measure("head commit")
        assert api.mihomo_ruleset_get(table_id=101, stream_id=1, limit=1).retval < 0
        assert get().domain_count == current + 1
        packet(fake, 904)
        forwarded(904)
        packet(fake, 905, 5102)
        time.sleep(0.05)
        assert not any(IP in pkt and pkt[IP].id == 905 for pkt in packets(1))
        measure("old/new PG")
        pos = 70_000
        for remove, add in ((0, 1), (1, 1), (1, 0)):
            n = get().domain_count
            new = n - remove + add
            handle = begin(new, new + 3, 2)
            for stream in (1, 2):
                insert = (
                    row(1, "allow" if remove else "deny", "middle.example")
                    if stream == 1
                    else row(1, index=pos)
                )
                append(handle, stream, 0, [insert] if add else [], count=pos)
                append(
                    handle,
                    stream,
                    pos + add,
                    copy=pos + remove,
                    count=n - pos - remove + (3 if stream == 2 else 0),
                    delta=add - remove if stream == 2 else 0,
                )
            append(handle, 3, 0, count=2)
            commit(handle)
            assert get().domain_count == new
            assert (
                get(stream_id=2, offset=pos + 1, limit=1).entries[0].domain_index
                == pos + 1
            )
            if add:
                assert get(stream_id=1, offset=pos, limit=1).entries[0].group == (
                    "allow" if remove else "deny"
                )
            measure(f"middle -{remove} +{add}")
        # Recompile copied rows when a shared route splits, moves or merges.
        for i, groups in enumerate(
            [("deny", "deny"), ("deny", "allow"), ("allow", "deny"), ("allow", "allow")]
        ):
            handle = begin(2, 3, 0)
            append(handle, 1, 0, [row(1, g, "large.example") for g in groups])
            if i:
                append(handle, 2, 0, count=3)
            else:
                append(handle, 2, 0, [row(1, index=1), row(1), row(7, "deny")])
            commit(handle)
            assert get().domain_count == 2
            assert (
                f"entries {len(set(groups))} " in ok(api.cli_inband(cmd=summary)).reply
            )
            assert get(stream_id=1, offset=1, limit=1).entries[0].group == groups[1]
            entry = get(stream_id=2, limit=1).entries[0]
            assert entry.domain_index == 1 and str(entry.prefix) == "0.0.0.0/0"
            packet(fake, 910 + i, 5110 + i)
            if groups[1] == "allow":
                forwarded(910 + i)
            else:
                time.sleep(0.05)
                assert not any(
                    IP in pkt and pkt[IP].id == 910 + i for pkt in packets(1)
                )
        commit(begin(0, 0, 0))
        assert not get().domain_count
        assert "domain table 101" not in ok(api.cli_inband(cmd=summary)).reply
        stats.refresh()
        assert stats["/mihomo/rules/current-bytes"] == 0
        measure("clear")
        # Large ordered streams still obey the configured byte budgets.
        handle = begin(1, 524288, 0)
        ok(api.mihomo_ruleset_abort(handle=handle))
        get()
        assert (
            api.mihomo_ruleset_begin(
                table_id=101, domain_table_id=101, domain_count=1, policy_count=524289
            ).retval
            < 0
        )
        # Allow either upload by itself, but not their combined resident charge.
        ok(api.cli_inband(cmd="ip table add 102"))
        handles = []
        count = 262176
        for table in (101, 102):
            ok(api.mihomo_ruleset_get(table_id=table))
            handle = ok(
                api.mihomo_ruleset_begin(
                    table_id=table,
                    domain_table_id=table,
                    domain_count=count,
                    policy_count=2,
                )
            ).handle
            handles.append(handle)
            names = [row(1, "deny", f"repeat{i}.example") for i in range(32)]
            for pos in range(0, count, 32):
                append(handle, 1, pos, names)
            append(handle, 2, 0, [row(1), row(7, "allow")])
        commit(handles[0])
        assert api.mihomo_ruleset_commit(handle=handles[1]).retval < 0
        assert not ok(api.mihomo_ruleset_get(table_id=102)).domain_count
        assert get().domain_count == count
        stats.refresh()
        assert not stats["/mihomo/rules/staging-bytes"]
        measure("interleaved")
        commit(begin(0, 0, 0))
        handle = begin(0, 0, 1)
        append(handle, 3, 0, [row(5, "deny", prefix="10.0.0.0/8")])
        commit(handle)
        assert get().fib_count == 1
        commit(begin(0, 0, 0))

    check_fakeip(api, workers, capacity, run)


if __name__ == "__main__":
    main(
        check_ruleset,
        "plugin mihomo_dns_plugin.so { enable }",
        __doc__,
        with_runtime=True,
    )
