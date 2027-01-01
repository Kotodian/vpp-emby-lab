#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run encryption.py BUILD XRAY --mihomod DAEMON inside an isolated netns."""

import argparse
import tempfile
from contextlib import ExitStack
from pathlib import Path

import run
import xudp
from dialer import interfaces
from endpoint import USER, endpoint, keypair
from policy import check, policy, update, verify


def check_posts(trace):
    # Each GET creates a session. Inspect POST sequence zero as seen by Xray.
    sessions = set()
    first = []
    method = path = None
    for line in trace.read_text().splitlines():
        name, value = line.split(" ", 1)
        if name == ":method":
            method = value
        elif name == ":path":
            path = value.partition("?")[0]
            if method == "GET":
                sessions.add(path)
        elif name == "content-length" and method == "POST" and path.endswith("/0"):
            sessions.remove(path[:-2])
            first.append(int(value))
    assert not sessions and len(first) == 3, first
    cold, warm, replaced = first
    # Native handshake, then a ticket with one AEAD record and IPv4 VLESS.
    assert cold >= 2389 and replaced >= 2389, first
    ticket = 1154 + 21 + 26
    # The first payload can share the POST as a second encrypted record.
    assert warm in (ticket, ticket + 21 + len(run.FIRST)), first
    print("Xray TCP first POST bytes (cold, ticket, reconfigured)", first)


def exercise(args, root, workers, udp):
    public, decryption = keypair(args.xray)
    trace = root / "trace"
    with ExitStack() as stack:
        echo, upstream = stack.enter_context(
            endpoint(root, args.xray, trace, udp=udp, decryption=decryption)
        )
        api = stack.enter_context(run.instance(args.build, root, workers))

        def cli(command):
            reply = api.cli_inband(cmd=command)
            check(reply)
            return reply.reply

        cli("session enable")
        busy = stack.enter_context(
            policy(api, cli, root, args.mihomod, root / "daemon.log", USER, udp, public)
        )
        verify(api, "/lab", USER, public)
        interfaces(cli)
        bridge = run.Bridges(root, cli, int(bool(workers)), upstream)
        stack.callback(bridge.close)
        stats = run.peer.Counters(root, bridge.worker)
        stack.callback(stats.segment.disconnect)
        if udp:
            xudp.exchange(bridge, echo, echo.getsockname()[1])
            drops = stats.segment["/mihomo/session/udp-tx-drops"]
            assert sum(row[0] for row in drops) == 2, drops
            update(api, busy, True, udp, public)
            run.drain(bridge, stats, concurrent_dials=len(bridge.connections))
            update(api, busy, False, udp, public)
        else:
            # Both clients enter on the same worker before the busy update.
            run.exchange(api, bridge, echo, "redial")
            run.exchange(api, bridge, echo, "upload", busy)
            update(api, busy, False, udp, public)
            run.exchange(api, bridge, echo, "cancel")
            run.drain(bridge, stats)
        cli("set int ip address pg2 203.0.113.1/24 del")
        cli("set int ip table pg2 0")
    if not udp:
        check_posts(trace)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("xray", type=Path)
    parser.add_argument("--mihomod", type=Path, required=True)
    parser.add_argument("--workers", type=int, choices=(0, 2))
    args = parser.parse_args()
    args.build = args.build.resolve()
    args.xray = args.xray.resolve()
    for workers in (0, 2) if args.workers is None else (args.workers,):
        for udp in (False, True):
            with tempfile.TemporaryDirectory() as tmp:
                exercise(args, Path(tmp), workers, udp)
            print("PASS", workers, "encrypted", "XUDP" if udp else "TCP", flush=True)
