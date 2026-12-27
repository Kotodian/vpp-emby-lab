#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run dialer.py BUILD SNELL-PEER SS-PEER with the upstream Go test servers."""

import argparse
import os
import select
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

from run import (
    Bridge,
    MODES,
    SERVER,
    check,
    encode,
    exercise,
    instance,
    policy,
    scenario,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "mihomo_ss/test"))
from sspeer import server


def run(args, workers, mode):
    case = scenario(mode)
    keys = os.urandom(16)
    with tempfile.TemporaryDirectory() as tmp, subprocess.Popen(
        [args.snell.resolve()], stdin=subprocess.PIPE, stdout=subprocess.PIPE
    ) as peer:
        try:
            peer.stdin.write(encode(case))
            peer.stdin.close()
            port = int(peer.stdout.readline())
            # The Snell server has no route from VPP. Only the outer SS
            # service may forward the connection to its loopback listener.
            case["Server"] = "198.18.0.7"
            target = f'{case["Server"]}:443'
            root = Path(tmp)
            with instance(args.build.resolve(), root, workers, dialer=True) as (
                api,
                threads,
            ):

                def cli(command):
                    reply = api.cli_inband(cmd=command)
                    check(reply)
                    return reply.reply

                with policy(api, cli, case), server(
                    args.ss, 1, keys, target, f"127.0.0.1:{port}"
                ) as (address, outer):
                    check(
                        api.mihomo_ss_add_del(
                            is_add=True,
                            name="entry",
                            server=SERVER,
                            port=443,
                            cipher=1,
                            key_count=1,
                            keys=keys.ljust(256, b"\0"),
                        )
                    )
                    check(
                        api.mihomo_session_outbound_add_del(is_add=True, name="entry")
                    )
                    group = mode == "unshaped"
                    binding = dict(
                        name="local", dialer="via" if group else "entry", is_group=group
                    )
                    member = dict(group="via", outbound="entry")
                    if group:
                        check(api.mihomo_group_add_del(is_add=True, name="via"))
                        assert (
                            api.mihomo_dialer_add_del(is_add=True, **binding).retval < 0
                        )
                        check(api.mihomo_group_member_add_del(is_add=True, **member))
                        check(api.mihomo_group_select(**member))
                    check(api.mihomo_dialer_add_del(is_add=True, **binding))
                    if group:
                        assert (
                            api.mihomo_group_member_add_del(
                                is_add=False, **member
                            ).retval
                            == -155
                        )
                    with socket.create_connection(address, 5) as sock:
                        bridge = Bridge(cli, root, int(bool(workers)), sock)
                        exercise(api, bridge, case, threads)
                    assert select.select([outer.stdout], [], [], 2)[0]
                    assert outer.stdout.readline().strip() == f"tcp {target}"
                    check(api.mihomo_dialer_add_del(is_add=False, name="local"))
                    if group:
                        check(api.mihomo_group_member_add_del(is_add=False, **member))
                        check(api.mihomo_group_add_del(is_add=False, name="via"))
                    check(
                        api.mihomo_session_outbound_add_del(is_add=False, name="entry")
                    )
                    check(api.mihomo_ss_add_del(is_add=False, name="entry"))
            assert peer.wait(timeout=5) == 0
        finally:
            if peer.poll() is None:
                peer.kill()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("snell", type=Path)
    parser.add_argument("ss", type=Path)
    args = parser.parse_args()
    for workers in (0, 2):
        for mode in MODES:
            run(args, workers, mode)
            print("PASS", workers, mode, flush=True)
