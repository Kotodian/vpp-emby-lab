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

    def remove():
        return api.mihomo_group_member_add_del(
            is_add=False, group="allow", outbound="allow"
        )

    keys = [
        dict(kind=1, pattern="one.example", group="allow"),
        dict(kind=2, pattern="example", group="deny"),
        dict(kind=3, pattern="a.*", group="allow"),
        dict(kind=4, pattern=r"^one\.example$", group="deny"),
        dict(kind=1, pattern="one.example", group="deny"),
    ]
    ok(table(keys))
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
    assert table([]).retval < 0
    assert {d.table_id for d in api.mihomo_domain_policy_dump()} == {101, 102}
    for fib in (101, 102):
        ok(policy(fib, []))
        ok(api.cli_inband(cmd=f"ip table del {fib}"))
    assert remove().retval < 0
    ok(table([]))
    ok(remove())
    assert not list(api.mihomo_domain_table_dump())
    assert not list(api.mihomo_domain_policy_dump())
    assert not any(d.table.table_id in (101, 102) for d in api.ip_table_dump())


if __name__ == "__main__":
    main(check_domain)
