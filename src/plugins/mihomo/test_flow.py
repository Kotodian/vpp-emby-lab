#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise IPv4 flow bindings in a private VPP with DPDK no-pci.

From the repository root, run with a native CMake build of dpdk, acl, sfdp_services and mihomo:
PYTHONPATH=src/vpp-api/python python3 src/plugins/mihomo/test_flow.py build-root/build-m01
Append --workers 2 to inject reverse traffic on another worker and exercise
a drain spanning multiple VLIB frames.

Reserve one SFDP tenant and unique context per policy table, both with the
table ID. Configure both service chains before sending traffic and drain
sessions before removing the tenant. Keep SFDP interface input disabled
on the policy interface. pg2 exercises a separate SFDP tenant.
Both directions enter policy table 101. Traffic outside a Mihomo DPO bypasses
the bindings. SFDP owns lookup, handoff and L4 lifecycle.
Fragments drop before classification. Other protocols use the current selection.
"""

import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

from vpp_papi import VPPApiClient


def check_flows(api, workers, capacity):
    def cli(command):
        result = api.cli_inband(cmd=command)
        assert result.retval == 0, (command, result)
        return result.reply

    def check(reply, expected=0):
        assert reply.retval == expected, reply

    def tx():
        match = re.search(r"tx packets\s+(\d+)", cli("show interface pg1"))
        return int(match[1]) if match else 0

    def send(stream, expected):
        before = tx()
        cli(f"packet-generator enable-stream {stream}")
        time.sleep(0.05)
        actual = tx() - before
        if expected is not None:
            assert actual == expected, (stream, actual, cli("show mihomo flows"))
        return actual

    cli("ip table add 101")
    cli("create packet-generator interface pg0")
    cli("set int ip table pg0 101")
    cli("set int ip address pg0 192.0.2.1/24")
    cli("set int state pg0 up")
    cli("create packet-generator interface pg1")
    cli("set int ip address pg1 198.51.100.2/24")
    cli("set int ip address pg1 192.0.2.3/24")
    cli("set int state pg1 up")
    cli("set ip neighbor pg1 198.51.100.1 02:00:00:00:01:01 static")
    cli("set ip neighbor pg1 192.0.2.2 02:00:00:00:02:02 static")

    check(api.mihomo_group_add_del(is_add=True, name="media"))
    for name, action in (("allow", 1), ("deny", 2)):
        check(api.mihomo_outbound_add_del(is_add=True, name=name, action=action))
        check(
            api.mihomo_group_member_add_del(is_add=True, group="media", outbound=name)
        )
    check(api.mihomo_group_select(group="media", outbound="allow"))
    for prefix in ("198.51.100.0/24", "192.0.2.2/32"):
        check(
            api.mihomo_fib_rule_add_del(
                is_add=True, table_id=101, group="media", prefix=prefix
            )
        )

    for name, protocol, port in (
        ("old", "UDP", 4321),
        ("new", "UDP", 4322),
        ("tcp", "TCP", 4321),
        ("overflow", "UDP", 9876),
    ):
        flags = "SYN" if protocol == "TCP" else ""
        limit = 1 if protocol == "TCP" else 3
        cli(
            f"packet-generator new {{ name {name} limit {limit} node ip4-input "
            f"size 64-64 interface pg0 data {{ {protocol}: 192.0.2.2 -> 198.51.100.1 "
            f"{protocol}: {port} -> 1234 {flags} incrementing 100 }} }}"
        )
    cli(
        f"packet-generator new {{ name back limit 3 worker {int(workers > 0)} "
        "node ip4-input size 64-64 interface pg0 data { UDP: 198.51.100.1 "
        "-> 192.0.2.2 UDP: 1234 -> 4321 incrementing 100 } }"
    )
    for name, data in (
        ("first", "UDP: 192.0.2.2 -> 198.51.100.1 mf UDP: 1111 -> 1234"),
        ("later", "UDP: 192.0.2.2 -> 198.51.100.1 fragment id 1 offset 16"),
        ("outside", "UDP: 192.0.2.2 -> 203.0.113.1 UDP: 1111 -> 1234"),
        ("other", "GRE: 192.0.2.2 -> 198.51.100.1"),
    ):
        cli(
            f"packet-generator new {{ name {name} limit 3 node ip4-input "
            f"size 64-64 interface pg0 data {{ {data} incrementing 100 }} }}"
        )

    for name, data in (
        ("synack", "198.51.100.1 -> 192.0.2.2 TCP: 1234 -> 4321 SYN ACK"),
        ("ack", "192.0.2.2 -> 198.51.100.1 TCP: 4321 -> 1234 ACK"),
    ):
        cli(
            f"packet-generator new {{ name {name} limit 1 node ip4-input "
            f"size 64-64 interface pg0 data {{ TCP: {data} incrementing 100 }} }}"
        )

    def sessions():
        return list(api.sfdp_session_dump())

    def tenants():
        return {t.tenant_id: t for t in api.sfdp_tenant_v2_dump()}

    def wait_empty():
        deadline = time.monotonic() + 5
        while sessions():
            assert time.monotonic() < deadline, sessions()
            time.sleep(0.05)
        print(cli("show mihomo flows"))

    assert not tenants()
    check(api.sfdp_tenant_delete(tenant_id=101, context_id=101), -6)
    send("old", 3)
    cli("sfdp tenant add 101 context 101")
    for direction in ("forward", "reverse"):
        cli(
            f"set sfdp services tenant 101 sfdp-l4-lifecycle mihomo-output-ip4 {direction}"
        )
        if direction == "forward":
            send("old", 0)
            assert not sessions()
            assert "Invalid SFDP tenant or service chain" in cli("show errors")
    for timeout in ("embryonic", "established"):
        cli(f"set sfdp timeout tenant 101 {timeout} 2")
    (legacy,) = api.sfdp_tenant_dump()
    tenant = tenants()[101]
    assert tenant.index == legacy.index and tenant.context_id == legacy.context_id
    assert tenant.forward_bitmap == legacy.forward_bitmap != 0
    assert tenant.reverse_bitmap == legacy.reverse_bitmap != 0
    assert tenant.active_sessions == 0
    send("outside", 0)
    send("first", 0)
    send("later", 0)
    assert re.search(r"mihomo-group-ip4\s+IPv4 fragment", cli("show errors"))
    send("other", 3)
    assert not sessions()
    send("old", 3)
    (old,) = sessions()
    print(old)
    assert old.tenant_id == 101 and old.protocol == 17
    assert old.keys[0].context_id == 101 and old.keys[0].init_port == 4321
    check(api.mihomo_group_select(group="media", outbound="deny"))
    check(api.mihomo_group_member_add_del(is_add=False, group="media", outbound="allow"))
    check(api.mihomo_outbound_add_del(is_add=False, name="allow"), -155)
    time.sleep(1.1)
    send("back", 3)
    (back,) = sessions()
    assert back.session_id == old.session_id and back.thread_index == old.thread_index
    time.sleep(1.1)
    send("old", 3)
    send("new", 0)
    assert len(sessions()) == tenants()[101].active_sessions == 2
    check(api.sfdp_tenant_delete(tenant_id=101, context_id=101), -155)
    check(api.sfdp_tenant_add_del(tenant_id=101, is_del=True), -1)
    check(api.sfdp_tenant_drain(tenant_id=101, context_id=202), -7)
    send("old", 3)
    stats = cli("show mihomo flows")
    print(stats)
    assert "outbound allow refs 1" in stats and "outbound deny refs 1" in stats
    if workers:
        errors = cli("show errors")
        print(errors)
        assert re.search(r"sfdp-lookup-ip4.*remote flow", errors)
    wait_empty()
    assert "outbound deny refs 0" in cli("show mihomo flows")
    check(api.mihomo_outbound_add_del(is_add=False, name="allow"))
    send("back", 0)
    send("old", 0)
    (fresh,) = sessions()
    print(fresh)
    assert fresh.session_id != old.session_id
    if not workers:
        assert fresh.session_idx == old.session_idx
    assert "outbound deny refs 1" in cli("show mihomo flows")
    check(api.sfdp_kill_session(session_index=fresh.session_idx, is_all=False))
    wait_empty()
    assert "outbound deny refs 0" in cli("show mihomo flows")
    send("tcp", 0)
    (tcp,) = sessions()
    assert tcp.protocol == 6
    check(api.mihomo_outbound_add_del(is_add=True, name="allow", action=1))
    check(api.mihomo_group_member_add_del(is_add=True, group="media", outbound="allow"))
    check(api.mihomo_group_select(group="media", outbound="allow"))
    send("synack", 0)
    send("ack", 0)
    (established,) = sessions()
    assert established.session_id == tcp.session_id and established.state == 1
    assert "outbound deny refs 1" in cli("show mihomo flows")
    check(api.sfdp_kill_session(is_all=True))
    wait_empty()

    count = capacity + 8
    cli(
        f"packet-generator new {{ name fill limit {count} node ip4-input size 64-64 "
        "interface pg0 data { UDP: 192.0.2.2 -> 198.51.100.1 "
        f"UDP: 5000-{4999 + count} -> 1234 incrementing 100 }} }}"
    )
    forwarded = send("fill", None)
    active = len(sessions())
    print("active", active, cli("show errors"))
    # Per-thread caches can reserve slots on the other worker.
    assert forwarded == active and capacity - 2 <= active <= capacity
    assert f"outbound allow refs {active}" in cli("show mihomo flows")
    send("overflow", 0)
    assert "table overflow" in cli("show errors")
    assert len(sessions()) == active
    send("fill", active)
    assert tenants()[101].active_sessions == active
    check(api.sfdp_tenant_drain(tenant_id=101, context_id=101))
    wait_empty()
    assert tenants()[101].active_sessions == 0
    assert "outbound allow refs 0" in cli("show mihomo flows")

    # Independent SFDP interface on pg2, with tenant ID distinct from context.
    check(api.sfdp_tenant_add_del(tenant_id=202, context_id=303, is_del=False))
    cli("create packet-generator interface pg2")
    cli("set int ip address pg2 203.0.113.1/24")
    cli("set int state pg2 up")
    cli("set sfdp interface-input pg2 tenant 202")
    cli("set sfdp timeout tenant 202 embryonic 60")
    cli("set sfdp services tenant 202 sfdp-l4-lifecycle mihomo-output-ip4 forward")
    cli(
        "packet-generator new { name independent limit 1 node ip4-input size 64-64 "
        "interface pg2 data { UDP: 203.0.113.2 -> 198.51.100.1 "
        "UDP: 9876 -> 1234 incrementing 100 } }"
    )
    send("independent", 0)
    assert "outbound allow refs 0" in cli("show mihomo flows")
    send("old", 3)
    state = tenants()
    assert state[202].context_id == 303
    assert state[101].active_sessions == state[202].active_sessions == 1
    # A partial service withdrawal retires only admitted flows, even if
    # both directions are restored before the owner completes its sweep.
    cli("set sfdp services tenant 101 sfdp-l4-lifecycle reverse")
    cli("set sfdp services tenant 101 sfdp-l4-lifecycle mihomo-output-ip4 reverse")
    deadline = time.monotonic() + 1
    while tenants()[101].active_sessions:
        assert time.monotonic() < deadline
        time.sleep(0.01)
    assert tenants()[202].active_sessions == 1
    assert "outbound allow refs 0" in cli("show mihomo flows")
    send("old", 3)
    assert "outbound allow refs 1" in cli("show mihomo flows")
    check(api.sfdp_tenant_delete(tenant_id=202, context_id=202), -7)
    check(api.sfdp_tenant_drain(tenant_id=202, context_id=101), -7)
    check(api.sfdp_tenant_drain(tenant_id=303, context_id=303), -6)
    check(api.sfdp_tenant_drain(tenant_id=101, context_id=101))
    check(api.sfdp_tenant_drain(tenant_id=101, context_id=101))
    deadline = time.monotonic() + 1
    while tenants()[101].active_sessions:
        assert time.monotonic() < deadline
        time.sleep(0.01)
    (remaining,) = sessions()
    assert remaining.tenant_id == 202
    check(api.sfdp_tenant_delete(tenant_id=101, context_id=101))
    check(api.sfdp_tenant_delete(tenant_id=101, context_id=101), -6)
    check(api.sfdp_tenant_add_del(tenant_id=404, context_id=505, is_del=False))
    assert tenants()[404].index == state[101].index
    check(api.sfdp_tenant_drain(tenant_id=101, context_id=101), -6)
    check(api.sfdp_tenant_delete(tenant_id=404, context_id=505))
    send("old", 3)
    assert tenants()[202].active_sessions == 1
    cli("set sfdp interface-input pg2 tenant 202 disable")
    check(api.sfdp_tenant_drain(tenant_id=202, context_id=303))
    wait_empty()
    check(api.sfdp_tenant_add_del(tenant_id=202, is_del=True))
    assert not tenants()

    # Service chains can also be configured before installing a rule.
    cli("ip table add 707")
    cli("create packet-generator interface pg3")
    cli("set int ip table pg3 707")
    cli("set int ip address pg3 192.0.2.1/24")
    cli("set int state pg3 up")
    check(api.sfdp_tenant_add_del(tenant_id=707, context_id=707, is_del=False))
    for direction in ("forward", "reverse"):
        cli(
            f"set sfdp services tenant 707 sfdp-l4-lifecycle mihomo-output-ip4 {direction}"
        )
    check(
        api.mihomo_fib_rule_add_del(
            is_add=True, table_id=707, group="media", prefix="198.51.100.0/24"
        )
    )
    cli(
        "packet-generator new { name second limit 1 node ip4-input size 64-64 "
        "interface pg3 data { UDP: 192.0.2.2 -> 198.51.100.1 "
        "UDP: 4321 -> 1234 incrementing 100 } }"
    )
    send("second", 1)
    assert tenants()[707].active_sessions == 1
    if workers:
        cli(
            "packet-generator new { name peer limit 1 worker 1 node ip4-input "
            "size 64-64 interface pg3 data { UDP: 192.0.2.2 -> 198.51.100.1 "
            "UDP: 4322 -> 1234 incrementing 100 } }"
        )
        send("peer", 1)
        assert {s.thread_index for s in sessions()} == {1, 2}

    check(api.mihomo_group_select(group="media", outbound="deny"))
    check(api.mihomo_group_member_add_del(is_add=False, group="media", outbound="allow"))

    # Grow all three pools while only SFDP sessions pin the old outbound.
    for i in range(32):
        name = f"grow-{i}"
        check(api.mihomo_group_add_del(is_add=True, name=name))
        check(api.mihomo_outbound_add_del(is_add=True, name=name, action=2))
        check(api.mihomo_group_member_add_del(is_add=True, group=name, outbound=name))
        check(api.mihomo_group_select(group=name, outbound=name))
        check(
            api.mihomo_fib_rule_add_del(
                is_add=True, table_id=707, group=name, prefix=f"10.77.0.{i}/32"
            )
        )
    cli("clear node counters")
    cli("clear interfaces")
    assert f"outbound allow refs {2 if workers else 1}" in cli("show mihomo flows")
    check(api.mihomo_outbound_add_del(is_add=False, name="allow"), -155)
    check(api.mihomo_outbound_add_del(is_add=True, name="allow", action=2), -155)
    send("old", 0)
    send("second", 1)
    if workers:
        peer = next(s for s in sessions() if s.thread_index == 2)
        check(api.sfdp_kill_session(session_index=peer.session_idx, is_all=False))
        deadline = time.monotonic() + 2
        while tenants()[707].active_sessions > 1:
            assert time.monotonic() < deadline
            time.sleep(0.01)
        assert "outbound allow refs 1" in cli("show mihomo flows")
        check(api.mihomo_outbound_add_del(is_add=False, name="allow"), -155)

    check(api.sfdp_tenant_drain(tenant_id=707, context_id=707))
    wait_empty()
    old_ids = {o.name: o.outbound_id for o in api.mihomo_outbound_dump()}
    check(api.mihomo_outbound_add_del(is_add=False, name="allow"))
    check(api.mihomo_outbound_add_del(is_add=True, name="reuse", action=2))
    new_ids = {o.name: o.outbound_id for o in api.mihomo_outbound_dump()}
    assert new_ids["reuse"] == old_ids["allow"]
    check(api.mihomo_outbound_add_del(is_add=False, name="reuse"))
    check(api.sfdp_tenant_delete(tenant_id=707, context_id=707))
    assert not tenants()


def main(
    check=check_flows,
    extra_plugins="",
    description=__doc__,
    with_runtime=False,
    sessions_log2=None,
):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("build", type=Path)
    parser.add_argument("--workers", type=int, choices=(0, 2), default=0)
    args = parser.parse_args()
    build = args.build.resolve()
    if sessions_log2 is None:
        sessions_log2 = 10 if args.workers else 5
    plugins = next(build.glob("lib*/**/vpp_plugins/mihomo_plugin.so")).parent
    with tempfile.TemporaryDirectory(prefix="mihomo-") as runtime:
        tag = Path(runtime).name
        config = f"""
unix {{ nodaemon runtime-dir {runtime} }}
api-segment {{ prefix {tag} }}
socksvr {{ socket-name {runtime}/api.sock }}
statseg {{ socket-name {runtime}/stats.sock }}
buffers {{ page-size 4K }}
plugins {{ path {plugins} plugin default {{ disable }}
          plugin acl_plugin.so {{ enable }} plugin sfdp_services_plugin.so {{ enable }}
          plugin dpdk_plugin.so {{ enable }} plugin mihomo_plugin.so {{ enable }}
          {extra_plugins} }}
dpdk {{ no-pci no-vmbus no-hugetlb file-prefix {tag} }}
sfdp {{ sessions-log2 {sessions_log2} tenants-log2 4 sessions-per-thread-cache-log2 1
       eviction-sessions-margin 0 timer-interval 0.02 }}
"""
        if args.workers:
            main_cpu, first, second = sorted(os.sched_getaffinity(0))[:3]
            config += f"cpu {{ main-core {main_cpu} corelist-workers {first},{second} }}"
        sock = Path(runtime) / "api.sock"
        with subprocess.Popen([build / "bin/vpp", *config.split()]) as process:
            try:
                deadline = time.monotonic() + 10
                while not sock.exists():
                    if process.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("VPP failed to start")
                    time.sleep(0.05)
                files = (build / "CMakeFiles").rglob("*.api.json")
                client = VPPApiClient(
                    apifiles=[str(f) for f in files], server_address=str(sock)
                )
                client.connect("mihomo-flow-test")
                try:
                    extra = (client, process.pid, runtime) if with_runtime else ()
                    check(client.api, args.workers, 1 << sessions_log2, *extra)
                finally:
                    client.disconnect()
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()


if __name__ == "__main__":
    main()
