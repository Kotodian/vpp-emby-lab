#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""PG delivery through nested load balances and pinned SFDP sessions."""

import time
from contextlib import closing
from pathlib import Path

from scapy.utils import RawPcapReader
from test_flow import main


def check_groups(api, workers, capacity, client, pid, runtime):
    def check(reply):
        assert reply.retval == 0, reply
        return reply

    def cli(command):
        return check(api.cli_inband(cmd=command)).reply

    def usage():
        return {r.name: r.idle_ms for r in api.mihomo_group_usage_dump()}

    unused = (1 << 64) - 1

    def update(group, mode, names, selected=0, inactive=()):
        members = [
            dict(name=n, active=n not in inactive, is_group=n.isupper()) for n in names
        ]
        return api.mihomo_group_lb_update(
            group=group, mode=mode, count=len(names), members=members, selected=selected
        )

    cli("ip table add 101")
    cli("create packet-generator interface pg0")
    cli("set int ip table pg0 101")
    cli("set int ip address pg0 192.0.2.1/24")
    cli("set int state pg0 up")
    cli("create packet-generator interface pg1")
    cli("set int ip address pg1 198.51.100.2/24")
    cli("set int state pg1 up")
    cli("set ip neighbor pg1 198.51.100.1 02:00:00:00:01:01 static")
    cli("ip route add 10.0.0.0/20 via 198.51.100.1 pg1")
    for name, action in (("allow", 1), ("deny", 2)):
        check(api.mihomo_outbound_add_del(is_add=True, name=name, action=action))
    for name in "ABCG":
        check(api.mihomo_group_add_del(is_add=True, name=name))
        check(update(name, 1, ["allow", "deny"]))
    check(update("G", 5, "ABC"))
    assert update("B", 1, "G").retval < 0
    assert update("A", 0, "").retval < 0
    rule = dict(table_id=101, group="G", prefix="10.0.0.0/20")
    check(api.mihomo_fib_rule_add_del(is_add=True, **rule))
    cli(
        "packet-generator new { name batch limit 4096 node ip4-input size 64-64 "
        "interface pg0 data { UDP: 192.0.2.2 -> 10.0.0.0-10.0.15.255 "
        "UDP: 1111 -> 1234 incrementing 100 } }"
    )

    def packets(stream, label):
        path = Path(runtime) / f"{label}.pcap"
        cli(f"packet-generator capture pg1 pcap {path}")
        cli(f"packet-generator enable-stream {stream}")
        time.sleep(0.08)
        cli("packet-generator capture pg1 disable")
        if not path.exists() or path.stat().st_size <= 24:
            return []
        with closing(RawPcapReader(str(path))) as reader:
            return [record[30:34] for record, _ in reader]

    def distribution(names):
        mapping = {}
        counts = []
        for winner in names:
            for n in names:
                check(update(n, 1, ["allow", "deny"], int(n != winner)))
            received = packets("batch", names + winner)
            counts.append(len(received))
            for address in received:
                assert address not in mapping, address
                mapping[address] = winner
        print(workers, names, counts, flush=True)
        assert len(mapping) == 4096
        assert all(abs(n * len(names) / 4096 - 1) < 0.2 for n in counts)
        return mapping

    # Reading or configuring a group must not wake lazy health checks.
    check(update("G", 1, "ABC"))
    assert list(api.mihomo_group_lb_dump())
    assert usage() == dict.fromkeys("ABCG", unused)
    assert len(packets("batch", "selected")) == 4096
    used = usage()
    assert used["G"] < unused and used["A"] < unused
    assert used["B"] == used["C"] == unused
    check(update("G", 5, "ABC"))
    after_update = usage()
    assert all(used[n] <= after_update[n] < unused for n in "AG")
    before = distribution("ABC")
    assert all(usage_ms < unused for usage_ms in usage().values())
    check(update("G", 5, "AC"))
    after = distribution("AC")
    assert all(after[key] == value for key, value in before.items() if value != "B")
    check(update("G", 4, "AC"))
    cli(
        "packet-generator new { name untracked limit 1 node ip4-input size 64-64 "
        "interface pg0 data { UDP: 192.0.2.2 -> 10.0.0.1 "
        "UDP: 4000 -> 1234 incrementing 100 } }"
    )
    cli("trace add pg-input 3")
    for i, expected in enumerate((0, 1, 0)):
        assert len(packets("untracked", f"untracked{i}")) == expected
    trace = cli("show trace")
    assert "index 3 -> target 1" in trace and "index 3 -> target 0" in trace, trace
    cli("clear trace")
    # The same group keeps a separate new-session cursor on this worker.
    cli("sfdp tenant add 101 context 101")
    for direction in ("forward", "reverse"):
        cli(
            f"set sfdp services tenant 101 sfdp-l4-lifecycle mihomo-output-ip4 {direction}"
        )
    check(update("G", 4, "AC"))
    for i in range(5):
        cli(
            f"packet-generator new {{ name f{i} limit 3 node ip4-input size 64-64 "
            f"interface pg0 data {{ UDP: 192.0.2.2 -> 10.0.0.1 "
            f"UDP: {5000 + i} -> 1234 incrementing 100 }} }}"
        )
    for i, expected in enumerate((0, 3, 0)):
        assert len(packets(f"f{i}", f"rr{i}")) == expected
        check(update("G", 4, "AC"))
    check(update("G", 4, "AC", inactive="A"))
    assert len(packets("f3", "active")) == 3
    check(update("G", 4, "AC", inactive="AC"))
    assert not packets("f4", "fallback")
    check(update("G", 3, ["deny"]))
    time.sleep(0.2)
    idle = usage()
    assert len(packets("f1", "pinned")) == 3
    # A pinned packet never selects the newly configured path.
    assert usage()["G"] > idle["G"]

    def connections():
        return check(api.mihomo_connections_get(table_id=101, cursor=0))

    def wait_count(expected):
        deadline = time.monotonic() + 3
        while (page := connections()).count != expected:
            assert time.monotonic() < deadline, page
            time.sleep(0.01)
        return page

    page = wait_count(5)
    pinned = next(row for row in page.connections if row.source_port == 5001)
    assert pinned.outbound == "allow" and pinned.destination_port == 1234
    assert pinned.upload == 6 * 64 and pinned.download == 0 and pinned.age_ms
    assert page.upload_total == 18 * 64
    close = api.mihomo_connections_close
    assert close(table_id=102, id=pinned.id).retval == -6
    check(close(table_id=101, id=pinned.id))
    wait_count(4)
    assert not packets("f1", "reused")
    assert close(table_id=101, id=pinned.id).retval == -6
    check(close(table_id=101, all=True))
    assert wait_count(0).upload_total == 21 * 64
    assert not packets("f1", "new")
    assert wait_count(1).connections[0].id != pinned.id
    check(api.mihomo_fib_rule_add_del(is_add=False, **rule))
    for name in "GABC":
        check(update(name, 0, ""))
        check(api.mihomo_group_add_del(is_add=False, name=name))
    assert not list(api.mihomo_group_lb_dump())
    assert not usage()
    check(api.mihomo_group_add_del(is_add=True, name="G"))
    check(update("G", 1, ["allow"]))
    assert usage() == {"G": unused}
    check(update("G", 0, ""))
    check(api.mihomo_group_add_del(is_add=False, name="G"))


if __name__ == "__main__":
    main(check_groups, with_runtime=True)
