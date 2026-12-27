#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise independent table ownership and replacement via the API socket."""

from test_flow import main


def check_domain(api, workers, capacity):
    def ok(reply):
        assert reply.retval == 0, reply

    def table(entries):
        return api.mihomo_domain_table_replace(
            domain_table_id=90, count=len(entries), entries=entries
        )

    def policy(fib, entries):
        return api.mihomo_domain_policy_replace(
            table_id=fib, domain_table_id=90, count=len(entries), entries=entries
        )

    for name, action in (("allow", 1), ("deny", 2)):
        ok(api.mihomo_group_add_del(is_add=True, name=name))
        ok(api.mihomo_outbound_add_del(is_add=True, name=name, action=action))
        ok(api.mihomo_group_member_add_del(is_add=True, group=name, outbound=name))
        ok(api.mihomo_group_select(group=name, outbound=name))

    def fib_counts():
        lines = api.cli_inband(cmd="show fib memory").reply.splitlines()
        return {
            cols[0]: int(cols[2])
            for cols in map(str.split, lines)
            if cols and cols[0] in ("Path", "Path-list", "Entry") and cols[1].isdigit()
        }

    def remove():
        return api.mihomo_group_member_add_del(
            is_add=False, group="allow", outbound="allow"
        )

    before = fib_counts()
    assert len(before) == 3
    large = [dict(kind=1, pattern=f"host{i}.example", group="allow") for i in range(2048)]
    ok(table(large))
    assert list(api.mihomo_domain_table_dump())[0].count == len(large)
    assert table(large + large[:1]).retval < 0
    live = fib_counts()
    assert live == {
        key: value + (len(large) if key == "Entry" else 1)
        for key, value in before.items()
    }
    summary = "show domain fib table 90 summary"
    assert "entries 2048 locks 1" in api.cli_inband(cmd=summary).reply
    ok(api.mihomo_group_member_add_del(is_add=True, group="allow", outbound="deny"))
    for member in ("deny", "allow"):
        ok(api.mihomo_group_select(group="allow", outbound=member))
        assert fib_counts() == live
    ok(table([]))
    assert fib_counts() == before

    keys = [
        dict(kind=1, pattern="one.example", group="allow"),
        dict(kind=2, pattern="example", group="deny"),
        dict(kind=3, pattern="a.*", group="allow"),
        dict(kind=4, pattern=r"^one\.example$", group="deny"),
        dict(kind=1, pattern="one.example", group="deny"),
    ]
    ok(table(keys))
    detail = api.cli_inband(cmd="show domain fib table 90").reply
    assert "entries 5 locks 1" in detail
    assert "[0] kind 1 one.example" in detail and "[4] kind 1 one.example" in detail
    assert "mihomo-rule[" in detail and "dpo-load-balance:" in detail
    assert remove().retval < 0
    for pattern in ("(abc", ".*", "(?=host)", r"(a)\1"):
        assert table([dict(kind=4, pattern=pattern, group="deny")]).retval < 0
    assert list(api.mihomo_domain_table_dump())[0].count == len(keys)
    entries = [
        dict(kind=k["kind"], domain_index=i, prefix="0.0.0.0/0", group="")
        for i, k in enumerate(keys)
    ]
    entries.append(dict(kind=7, domain_index=0, prefix="0.0.0.0/0", group="deny"))
    for fib in (101, 102):
        ok(api.cli_inband(cmd=f"ip table add {fib}"))
        ok(policy(fib, entries))
        assert policy(fib, entries + [dict(entries[-1], group="absent")]).retval < 0
    assert "entries 5 locks 3" in api.cli_inband(cmd=summary).reply
    assert table([]).retval < 0
    assert {d.table_id for d in api.mihomo_domain_policy_dump()} == {101, 102}
    for fib in (101, 102):
        ok(policy(fib, []))
        ok(api.cli_inband(cmd=f"ip table del {fib}"))
    assert remove().retval < 0
    ok(table([]))
    assert "domain table 90" not in api.cli_inband(cmd=summary).reply
    assert fib_counts() == before
    ok(remove())
    assert not list(api.mihomo_domain_table_dump())
    assert not list(api.mihomo_domain_policy_dump())
    assert not any(d.table.table_id in (101, 102) for d in api.ip_table_dump())


if __name__ == "__main__":
    main(check_domain)
