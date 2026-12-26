#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run with Scapy and PYTHONPATH=src/vpp-api/python:src/plugins/mihomo.

Pass the build directory and optionally --workers 2. All packets stay in PG.
"""

from pathlib import Path
import re
import tempfile
import time

from scapy.all import IP, TCP, rdpcap, wrpcap

from test_flow import main


def setup_policy(api):
    def cli(command):
        result = api.cli_inband(cmd=command)
        assert result.retval == 0, (command, result)
        return result.reply

    def check(reply):
        assert reply.retval == 0, reply

    cli("ip table add 101")
    cli("create packet-generator interface pg0")
    cli("set int ip table pg0 101")
    cli("set int ip address pg0 192.0.2.1/24")
    cli("set int state pg0 up")
    cli("create packet-generator interface pg1")
    cli("set int ip address pg1 192.0.2.3/24")
    cli("set int state pg1 up")
    cli("set ip neighbor pg1 192.0.2.2 02:00:00:00:02:02 static")
    cli("sfdp tenant add 101 context 101")
    cli("set sfdp timeout tenant 101 embryonic 1")
    for direction in ("forward", "reverse"):
        cli(
            f"set sfdp services tenant 101 sfdp-l4-lifecycle mihomo-output-ip4 {direction}"
        )
    check(api.mihomo_group_add_del(is_add=True, name="media"))
    assert api.mihomo_session_outbound_add_del(is_add=True, name="local").retval
    assert not list(api.mihomo_session_outbound_dump())
    cli("session enable")
    check(api.mihomo_session_outbound_add_del(is_add=True, name="local"))
    (local,) = api.mihomo_session_outbound_dump()
    assert local.name == "local"
    assert not list(api.mihomo_outbound_dump())
    check(api.mihomo_outbound_add_del(is_add=True, name="deny", action=2))
    for name in ("local", "deny"):
        check(api.mihomo_group_member_add_del(is_add=True, group="media", outbound=name))
    check(api.mihomo_group_select(group="media", outbound="local"))
    check(
        api.mihomo_fib_rule_add_del(
            is_add=True, table_id=101, group="media", prefix="198.51.100.0/24"
        )
    )

    return cli, check


def check_sessions(api, workers, capacity):
    cli, check = setup_policy(api)
    removed = api.cli_inband(cmd="mihomo session relay enable")
    assert removed.retval or "unknown input" in removed.reply.lower(), removed

    def send(i, flags, ack=0, seq=101):
        packet = IP(src="192.0.2.2", dst=f"198.51.100.{i+1}") / TCP(
            sport=4000 + i, dport=443 + i, seq=seq, flags=flags, ack=ack
        )
        name = f"tcp{i}{flags}{seq}"
        path = root / f"{name}.pcap"
        wrpcap(str(path), [packet])
        cli(
            f"packet-generator new {{ name {name} limit 1 worker {i if workers else 0} "
            f"node ip4-input interface pg0 pcap {path} }}"
        )
        cli(f"packet-generator enable-stream {name}")
        time.sleep(0.05)

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        capture = root / "reply.pcap"
        cli(f"packet-generator capture pg1 pcap {capture} count 2")
        for i in range(2):
            send(i, "S", seq=100)
        assert capture.exists(), (cli("show errors"), cli("show session verbose"))
        replies = sorted(rdpcap(str(capture)), key=lambda p: p[TCP].dport)
        assert len(replies) == 2, replies
        check(api.mihomo_group_select(group="media", outbound="deny"))
        check(
            api.mihomo_group_member_add_del(is_add=False, group="media", outbound="local")
        )
        assert api.mihomo_session_outbound_add_del(is_add=False, name="local").retval
        for i, reply in enumerate(replies):
            assert reply[IP].src == f"198.51.100.{i+1}"
            assert reply[TCP].sport == 443 + i and reply[TCP].dport == 4000 + i
            assert reply[TCP].flags == "SA" and reply[TCP].ack == 101
            send(i, "A", (reply[TCP].seq + 1) & 0xFFFFFFFF)
        flows = list(api.sfdp_session_dump())
        assert len(flows) == 2 and all(flow.state == 1 for flow in flows), flows
        assert sorted(flow.thread_index for flow in flows) == ([1, 2] if workers else [0, 0])
        state = cli("show mihomo session")
        print(state)
        for i in range(2):
            owner = i + 1 if workers else 0
            assert any(
                line.startswith(f"thread {owner} session ")
                and f"client 192.0.2.2:{4000+i} target 198.51.100.{i+1}:{443+i}" in line
                for line in state.splitlines()
            ), (state, cli("show errors"))
        send(0, "RA", (replies[0][TCP].seq + 1) & 0xFFFFFFFF)
        closing = root / "close.pcap"
        cli(f"packet-generator capture pg1 pcap {closing}")
        send(1, "FA", (replies[1][TCP].seq + 1) & 0xFFFFFFFF)
        cli("packet-generator capture pg1 disable")
        (fin,) = [p[TCP] for p in rdpcap(str(closing)) if p[TCP].flags.F]
        assert fin.dport == 4001 and fin.ack == 102
        send(1, "A", (fin.seq + 1) & 0xFFFFFFFF, seq=102)
        deadline = time.monotonic() + 5
        while True:
            state = cli("show mihomo session")
            expected = "accepted 1 released 1" if workers else "accepted 2 released 2"
            if (
                state.count(expected) == (2 if workers else 1)
                and not re.search(r"pairs [1-9]", state)
                and not list(api.sfdp_session_dump())
                and "192.0.2.2:" not in cli("show session verbose")
            ):
                break
            assert time.monotonic() < deadline, (state, cli("show session verbose"))
            time.sleep(0.05)
        print(state)
        assert "target" not in state
    assert "outbound local refs 0" in cli("show mihomo flows")
    check(api.mihomo_session_outbound_add_del(is_add=False, name="local"))
    assert not list(api.mihomo_session_outbound_dump())


if __name__ == "__main__":
    main(
        check_sessions,
        extra_plugins="plugin mihomo_session_plugin.so { enable }",
        description=__doc__,
    )
