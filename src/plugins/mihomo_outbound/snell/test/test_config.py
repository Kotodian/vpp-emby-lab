#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise Snell bindings in test_flow's private no-pci VPP."""

from ipaddress import IPv4Address

from test_flow import main


def check_config(api, workers, capacity):
    node = dict(name="proxy", server=IPv4Address("192.0.2.2"), port=443, mode=0)

    def config(psk=b"a" * 12, userkey=b"", **changes):
        return dict(
            **(node | changes),
            psk_len=len(psk),
            psk=psk,
            userkey_len=len(userkey),
            userkey=userkey,
        )

    def add(**changes):
        return api.mihomo_snell_add_del(is_add=True, **config(**changes)).retval

    def matches(**changes):
        reply = api.mihomo_snell_matches(**config(**changes))
        assert reply.retval == 0
        assert not any("psk" in k or "userkey" in k for k in reply._fields)
        return reply.matches

    def delete(name="proxy"):
        return api.mihomo_snell_add_del(is_add=False, name=name).retval

    def session(name, create):
        return api.mihomo_session_outbound_add_del(is_add=create, name=name).retval

    assert not matches()
    assert add()
    assert api.cli_inband(cmd="session enable").retval == 0
    for invalid in (
        dict(name=""),
        dict(server="0.0.0.0"),
        dict(server="224.0.0.1"),
        dict(port=0),
        dict(mode=2),
        dict(psk=b"a" * 11),
    ):
        assert add(**invalid)
        assert api.mihomo_snell_matches(**config(**invalid)).retval < 0
    assert not list(api.mihomo_snell_dump())
    assert session("passive", True) == 0
    assert add(name="passive")
    assert session("passive", False) == 0
    assert api.cli_inband(cmd="api trace on nitems 64").retval == 0
    assert add() == 0
    assert matches()
    for change in (
        dict(name="other"),
        dict(mode=1),
        dict(server="192.0.2.3"),
        dict(port=444),
        dict(psk=b"b" * 12),
        dict(userkey=b"a"),
    ):
        assert not matches(**change)
        assert matches()
    assert session("proxy", True) == 0
    for tls in (False, True):
        probe = api.mihomo_probe_start(
            id=1,
            outbound="proxy",
            host="test.example",
            path="/",
            port=443,
            timeout_ms=1000,
            tls=tls,
        )
        assert probe.retval == -126  # Snell supplies only datagrams.
    assert delete()
    assert add() == 0
    assert add(psk=bytes(range(255))) == 0
    assert add(psk=bytes(range(255)), userkey=bytes(range(255))) == 0
    assert matches(psk=bytes(range(255)), userkey=bytes(range(255)))
    assert not matches(psk=bytes(range(255)), userkey=bytes(255))
    assert list(api.mihomo_snell_dump())
    assert api.cli_inband(cmd="api trace off").retval == 0
    for command in ("api trace dump", "api trace dump-json"):
        trace = api.cli_inband(cmd=command)
        assert trace.retval == 0 and "mihomo_snell_dump" in trace.reply
        assert "mihomo_snell_add_del" not in trace.reply
        assert "mihomo_snell_matches" not in trace.reply
    for i in range(32):
        assert add(name=f"extra-{i}", mode=1) == 0
    for i in range(32):
        assert delete(f"extra-{i}") == 0
    (entry,) = api.mihomo_snell_dump()
    for key, value in node.items():
        assert getattr(entry, key) == value, key
    assert not any("psk" in k or "userkey" in k for k in entry._fields)
    assert add(mode=1) == 0
    (entry,) = api.mihomo_snell_dump()
    assert entry.mode == 1
    assert session("proxy", False) == 0
    assert delete() == 0
    assert delete() == 0
    assert not list(api.mihomo_snell_dump())


if __name__ == "__main__":
    main(
        check_config,
        extra_plugins="plugin mihomo_outbound_plugin.so { enable }",
        description=__doc__,
    )
