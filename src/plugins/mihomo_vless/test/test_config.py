#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run with PYTHONPATH=src/vpp-api/python:src/plugins/mihomo and a build directory."""

from ipaddress import IPv4Address
from test_flow import main


def check_config(api, workers, capacity):
    node = dict(
        name="proxy",
        server=IPv4Address("192.0.2.2"),
        port=443,
        hostname="test.example",
        path="/lab",
        uuid=bytes(range(16)),
    )

    def add(**changes):
        return api.mihomo_vless_add_del(is_add=True, **(node | changes)).retval

    def delete(name):
        return api.mihomo_vless_add_del(is_add=False, name=name).retval

    def session(name, create):
        return api.mihomo_session_outbound_add_del(is_add=create, name=name).retval

    assert add()
    assert api.cli_inband(cmd="session enable").retval == 0
    for invalid in (
        dict(name=""),
        dict(server="0.0.0.0"),
        dict(server="224.0.0.1"),
        dict(port=0),
        dict(hostname="bad/host"),
        dict(path="/bad path"),
        dict(encryption=2),
        dict(public_key=bytes([1]) * 1184),
        dict(encryption=1, public_key=bytes([255]) * 1184),
    ):
        assert add(**invalid)
    assert not list(api.mihomo_vless_dump())
    assert session("passive", True) == 0
    assert add(name="passive")
    assert session("passive", False) == 0
    assert add() == 0
    assert session("proxy", True) == 0
    assert delete("proxy")
    assert add() == 0
    for i in range(32):
        assert add(name=f"extra-{i}") == 0
    node.update(port=8443, path="/updated?x=1")
    assert add() == 0
    for i in range(32):
        assert delete(f"extra-{i}") == 0
    assert add(encryption=1, public_key=bytes([255]) * 1184)
    (entry,) = api.mihomo_vless_dump()
    assert entry.encryption == 0 and entry.public_key == bytes(1184)
    for key, value in node.items():
        assert getattr(entry, key) == value, key
    assert session("proxy", False) == 0
    assert delete("proxy") == 0
    assert delete("proxy") == 0
    assert not list(api.mihomo_vless_dump())


if __name__ == "__main__":
    main(
        check_config,
        extra_plugins=" ".join(
            f"plugin {name}_plugin.so {{ enable }}"
            for name in ("http", "tlspicotls", "mihomo_session", "mihomo_vless")
        ),
        description=__doc__,
    )
