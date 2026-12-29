#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run like test_flow.py under sudo unshare -n with tap and cgroup v2.

The ordinary path ends at the VPP TUN RX counter. Two separate socket
cgroups represent tailscaled and Magpie, including newly opened sockets.
"""

import errno
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
from contextlib import ExitStack

from test_flow import main


def command(*args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs)


DESTINATION = "198.51.100.2"
QUERY = bytes.fromhex("1234 0100 0001 0000 0000 0000") + b"\x03www\x07example\0\0\1\0\1"


def service_socket(group):
    # The socket retains its creator's cgroup after descriptor transfer.
    parent, child = socket.socketpair()
    with parent, child:
        command(
            sys.executable,
            "-c",
            """
import os, socket, sys
from pathlib import Path
(Path(sys.argv[1]) / "cgroup.procs").write_text(str(os.getpid()))
with socket.socket(fileno=int(sys.argv[2])) as channel:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect((sys.argv[3], 443))
        socket.send_fds(channel, [b"s"], [sock.fileno()])
""",
            str(group),
            str(child.fileno()),
            DESTINATION,
            pass_fds=(child.fileno(),),
        )
        child.close()
        _, (fd,), _, _ = socket.recv_fds(parent, 1, 1)
        return socket.socket(fileno=fd)


def send_udp(port=443, payload=b"test"):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(payload, (DESTINATION, port))


def check(api, workers, capacity):
    def cli(cmd):
        reply = api.cli_inband(cmd=cmd)
        assert not reply.retval, (cmd, reply)
        return reply.reply

    def original_tx():
        link = command("ip", "-s", "-j", "link", "show", "dev", "original")
        return json.loads(link)[0]["stats64"]["tx"]["packets"]

    def received():
        match = re.search(r"ip4\s+(\d+)", cli("show interface tun101"))
        return int(match[1]) if match else 0

    def verify(host, tun):
        deadline = time.monotonic() + 2
        while received() < tun and time.monotonic() < deadline:
            time.sleep(0.01)
        assert received() == tun, cli("show interface")
        assert original_tx() == host, (original_tx(), host)

    command("sysctl", "-qw", "net.ipv6.conf.default.disable_ipv6=1")
    command("ip", "link", "add", "original", "type", "dummy")
    command("ip", "addr", "add", "192.0.2.1/24", "dev", "original")
    command("ip", "link", "set", "original", "up")
    command("ip", "route", "add", "default", "dev", "original")
    before = command("ip", "route", "show", "default")
    cli("create tap id 101 tun host-if-name vpptest host-ip4-addr 203.0.113.2/30")
    cli("set int ip address tun101 203.0.113.1/30")
    cli("set int state tun101 up")
    command("ip", "link", "set", "vpptest", "up")
    command("ip", "route", "add", "default", "dev", "vpptest", "table", "101")
    command(
        "ip", "rule", "add", "pref", "5100", "fwmark", "0x100/0x100", "table", "101"
    )
    with ExitStack() as stack:
        root = Path("/sys/fs/cgroup")
        # Mirror systemd system and user units without touching live slices.
        prefix = f"vpp-{os.getpid()}"

        def subgroup(parent, name):
            group = parent / name
            group.mkdir()
            stack.callback(group.rmdir)
            return group

        system = subgroup(root, f"{prefix}-system.slice")
        apps = subgroup(root, f"{prefix}-user.slice")
        for name in ("user-1000.slice", "user@1000.service", "app.slice"):
            apps = subgroup(apps, name)
        groups = [
            subgroup(system, "tailscaled.service"),
            subgroup(apps, "magpie.service"),
        ]
        sibling = subgroup(apps, "ordinary.service")
        existing = [stack.enter_context(service_socket(group)) for group in groups]
        for sock in existing:
            sock.send(b"before")
        verify(2, 0)
        command(
            "nft",
            "-f",
            "-",
            input=f"""
table ip vpp_ingress {{
  chain output {{
    type route hook output priority mangle; policy accept;
    socket cgroupv2 level 2 "{groups[0].relative_to(root)}" counter return
    socket cgroupv2 level 5 "{groups[1].relative_to(root)}" counter return
    meta mark set meta mark | 0x100
  }}
}}
""",
        )
        stack.callback(command, "nft", "delete", "table", "ip", "vpp_ingress")
        for sock in existing:
            sock.send(b"existing")
        verify(4, 0)
        for group in groups:
            with service_socket(group) as sock:
                sock.send(b"reconnected")
        verify(6, 0)
        with service_socket(sibling) as sock:
            sock.send(b"ordinary")
        verify(6, 1)
        rules = command("nft", "list", "chain", "ip", "vpp_ingress", "output")
        assert rules.count("counter packets 2 ") == 2, rules

        send_udp(53, QUERY)
        verify(6, 2)
        send_udp()
        verify(6, 3)
        with socket.socket() as tcp:
            tcp.setblocking(False)
            assert tcp.connect_ex((DESTINATION, 443)) == errno.EINPROGRESS
        verify(6, 4)
    command("ip", "rule", "del", "pref", "5100")
    command("ip", "route", "flush", "table", "101")
    assert command("ip", "route", "show", "default") == before
    send_udp()
    verify(7, 4)


if __name__ == "__main__":
    if os.path.samefile(
        "/proc/self/ns/net", "/proc/1/ns/net"
    ) or socket.if_nameindex() != [(1, "lo")]:
        raise SystemExit("requires a fresh unshare -n namespace")
    main(check, extra_plugins="plugin tap_plugin.so { enable }")
