#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise owner-local connection walks and expiry on a private no-pci VPP."""

import time

from test_flow import main


def check(reply):
    assert reply.retval == 0, reply
    return reply


def cli(api, command):
    return check(api.cli_inband(cmd=command)).reply


def inject(api, start, count, worker):
    cli(
        api,
        f"packet-generator new {{ name f{start} limit {count} worker {worker} "
        "node ip4-input size 64-64 interface pg0 data { "
        "UDP: 192.0.2.2 -> 198.51.100.1 "
        f"UDP: {start}-{start + count - 1} -> 1234 incrementing 100 }} }}",
    )
    cli(api, f"packet-generator enable-stream f{start}")


def create_sessions(api, workers):
    cli(api, "ip table add 101")
    cli(api, "create packet-generator interface pg0")
    cli(api, "set int ip table pg0 101")
    cli(api, "set int ip address pg0 192.0.2.1/24")
    cli(api, "set int state pg0 up")
    check(api.mihomo_group_add_del(is_add=True, name="media"))
    check(api.mihomo_outbound_add_del(is_add=True, name="deny", action=2))
    check(api.mihomo_group_member_add_del(is_add=True, group="media", outbound="deny"))
    check(api.mihomo_group_select(group="media", outbound="deny"))
    check(
        api.mihomo_fib_rule_add_del(
            is_add=True, table_id=101, group="media", prefix="198.51.100.0/24"
        )
    )
    cli(api, "sfdp tenant add 101 context 101")
    for direction in ("forward", "reverse"):
        cli(
            api,
            f"set sfdp services tenant 101 sfdp-l4-lifecycle mihomo-output-ip4 {direction}",
        )

    # Exercise merging owner pages and yielding a drain after a full frame.
    inject(api, 5000, 300, 0)
    inject(api, 5300, 300, int(bool(workers)))


def check_connections(api, workers, capacity):
    def snapshot():
        rows = {}
        cursor = 0
        while True:
            page = check(api.mihomo_connections_get(table_id=101, cursor=cursor))
            assert page.count <= 64 and page.count == len(page.connections)
            for row in page.connections:
                assert row.id not in rows and row.outbound == "deny", row
                assert row.upload == 64 and row.download == 0, row
                rows[row.id] = row.source_port
            if not page.next_cursor:
                return rows, page.upload_total
            assert page.next_cursor > cursor
            cursor = page.next_cursor

    def wait_count(expected):
        deadline = time.monotonic() + 5
        while True:
            rows, total = snapshot()
            if len(rows) == expected:
                return rows, total
            assert time.monotonic() < deadline, (len(rows), expected)
            time.sleep(0.01)

    table = cli(api, "show api message-table verbose")
    for name in (
        "mihomo_connections_get",
        "mihomo_connections_close",
        "mihomo_group_select",
        "mihomo_group_lb_update",
        "mihomo_group_dump",
        "mihomo_group_usage_dump",
        "mihomo_rule_dump",
    ):
        row = next(line for line in table.splitlines() if name in line.split())
        assert row.split()[-1] == "1", row
    assert snapshot() == ({}, 0)
    close = api.mihomo_connections_close
    assert close(table_id=101, id=0).retval == -6
    check(close(table_id=101, all=True))
    create_sessions(api, workers)
    rows, total = wait_count(600)
    assert total == 600 * 64 and set(rows.values()) == set(range(5000, 5600))
    assert len({s.thread_index for s in api.sfdp_session_dump()}) == max(workers, 1)
    assert not check(api.mihomo_connections_get(table_id=101, cursor=2**32 - 1)).count

    for port in (5000, 5300):
        flow_id = next(i for i, p in rows.items() if p == port)
        assert close(table_id=102, id=flow_id).retval == -6
        check(close(table_id=101, id=flow_id))
        assert close(table_id=101, id=flow_id).retval == -6
    wait_count(598)
    check(close(table_id=101, all=True))
    inject(api, 6000, 1, 0)
    remaining, total = wait_count(1)
    assert list(remaining.values()) == [6000] and total == 601 * 64
    check(close(table_id=101, all=True))
    assert wait_count(0) == ({}, total)
    print(workers, "workers, 600 -> 598 -> 1 -> 0, bytes", total)


if __name__ == "__main__":
    main(check_connections, sessions_log2=10)
