#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise IPv4 flow bindings in a private VPP with DPDK no-pci.

From the repository root, run with a native CMake build of dpdk and mihomo:
PYTHONPATH=src/vpp-api/python python3 src/plugins/mihomo/test_flow.py build-root/build-m01
Append --workers 2 to inject reverse traffic on a different worker.

Both directions enter policy table 101. Traffic outside a Mihomo DPO bypasses
the bindings. TCP and UDP share an idle timer policy, without TCP state tracking.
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


def check_flows(api, workers):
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
        assert actual == expected, (stream, actual, cli("show mihomo flows"))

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
        ("new", "TCP", 4321),
        ("full", "UDP", 4322),
    ):
        cli(
            f"packet-generator new {{ name {name} limit 3 node ip4-input "
            f"size 64-64 interface pg0 data {{ {protocol}: 192.0.2.2 -> 198.51.100.1 "
            f"{protocol}: {port} -> 1234 incrementing 100 }} }}"
        )
    cli(
        f"packet-generator new {{ name back limit 3 worker {int(workers > 0)} "
        "node ip4-input size 64-64 interface pg0 data { UDP: 198.51.100.1 "
        "-> 192.0.2.2 UDP: 1234 -> 4321 incrementing 100 } }"
    )
    send("old", 3)
    check(api.mihomo_group_select(group="media", outbound="deny"))
    check(api.mihomo_group_member_add_del(is_add=False, group="media", outbound="allow"))
    check(api.mihomo_outbound_add_del(is_add=False, name="allow"), -155)
    time.sleep(1.1)
    send("back", 3)
    time.sleep(1.1)
    send("old", 3)  # Only the reverse packet could have kept this binding alive.
    send("new", 0)
    send("full", 0)
    send("old", 3)
    stats = cli("show mihomo flows")
    print(stats)
    assert "active 2 limit 2" in stats and "full 3" in stats
    assert "reverse 3" in stats and "outbound allow refs 1" in stats
    assert "outbound deny refs 1" in stats
    if workers:
        assert re.search(r"handoff [1-9]", stats)

    time.sleep(2.3)
    stats = cli("show mihomo flows")
    print(stats)
    assert "active 0 limit 2" in stats and "outbound deny refs 0" in stats
    check(api.mihomo_outbound_add_del(is_add=False, name="allow"))
    send("back", 0)
    send("old", 0)
    assert "outbound deny refs 1" in cli("show mihomo flows")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--workers", type=int, choices=(0, 2), default=0)
    args = parser.parse_args()
    build = args.build.resolve()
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
          plugin dpdk_plugin.so {{ enable }} plugin mihomo_plugin.so {{ enable }} }}
dpdk {{ no-pci no-vmbus no-hugetlb file-prefix {tag} }}
mihomo {{ max-flows 2 idle-timeout 2 }}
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
                    check_flows(client.api, args.workers)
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
