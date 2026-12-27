# SPDX-License-Identifier: Apache-2.0
"""Loopback MetaCubeX echo service and isolated IPv4 PG topology."""

import base64
import os
import select
import subprocess
import time
from contextlib import contextmanager

from vpp_papi import VPPApiClient

CIPHERS = {
    1: "2022-blake3-aes-128-gcm",
    2: "2022-blake3-aes-256-gcm",
    3: "2022-blake3-chacha20-poly1305",
}
CASES = [(cipher, count) for count in range(1, 9) for cipher in (1, 2)] + [(3, 1)]
MEMBER = dict(group="media", outbound="local")
RULE = dict(table_id=101, group="media", prefix="198.51.100.0/24")


@contextmanager
def server(binary, cipher, keys, *forward):
    width = 16 if cipher == 1 else 32
    password = ":".join(
        base64.b64encode(keys[i : i + width]).decode()
        for i in range(0, len(keys), width)
    )
    with subprocess.Popen(
        [binary.resolve(), CIPHERS[cipher], *forward],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    ) as proc:
        try:
            proc.stdin.write(password + "\n")
            proc.stdin.close()
            assert select.select([proc.stdout], [], [], 5)[0]
            host, port = proc.stdout.readline().strip().split(":")
            assert host == "127.0.0.1"
            yield (host, int(port)), proc
        finally:
            proc.terminate()


@contextmanager
def instance(build, root, workers):
    build = build.resolve()
    root = root.resolve()
    plugins = next(build.glob("lib*/**/vpp_plugins/mihomo_ss_plugin.so")).parent
    names = "acl sfdp_services dpdk mihomo mihomo_session mihomo_ss"
    enabled = " ".join(f"plugin {n}_plugin.so {{ enable }}" for n in names.split())
    sock = root / "api.sock"
    config = f"""
unix {{ nodaemon runtime-dir {root} }}
api-segment {{ prefix {root.name} }}
socksvr {{ socket-name {sock} }}
statseg {{ socket-name {root}/stats.sock }}
buffers {{ page-size 4K }}
plugins {{ path {plugins} plugin default {{ disable }} {enabled} }}
dpdk {{ no-pci no-vmbus no-hugetlb file-prefix {root.name} }}
sfdp {{ sessions-log2 10 tenants-log2 4 sessions-per-thread-cache-log2 1
       eviction-sessions-margin 0 timer-interval 0.02 }}
tcp {{ timewait-time 1 }}
"""
    if workers:
        main, first, second = sorted(os.sched_getaffinity(0))[:3]
        config += f"cpu {{ main-core {main} corelist-workers {first},{second} }}"
    with subprocess.Popen([build / "bin/vpp", *config.split()], cwd=root) as proc:
        try:
            deadline = time.monotonic() + 10
            while not sock.exists():
                assert proc.poll() is None and time.monotonic() < deadline
                time.sleep(0.02)
            files = (build / "CMakeFiles").rglob("*.api.json")
            client = VPPApiClient(
                apifiles=[str(f) for f in files], server_address=str(sock)
            )
            client.connect("ss-test")
            try:
                yield client.api
            finally:
                client.disconnect()
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


def check(reply):
    assert reply.retval == 0, reply.retval


def configure(api, cli, cipher, keys):
    cli("session enable")
    cli("ip table add 101")
    cli("sfdp tenant add 101 context 101")
    for direction in ("forward", "reverse"):
        cli(
            f"set sfdp services tenant 101 sfdp-l4-lifecycle mihomo-output-ip4 {direction}"
        )
    cfg = dict(
        name="local",
        server="192.0.2.2",
        port=443,
        cipher=cipher,
        udp=True,
        key_count=len(keys) // (16 if cipher == 1 else 32),
        keys=keys.ljust(256, b"\0"),
    )
    assert not api.mihomo_ss_matches(**cfg).matches
    check(api.mihomo_ss_add_del(is_add=True, **cfg))
    assert api.mihomo_ss_matches(**cfg).matches
    assert not api.mihomo_ss_matches(**dict(cfg, keys=bytes(256))).matches
    assert api.mihomo_ss_add_del(is_add=True, **dict(cfg, key_count=9)).retval < 0
    (item,) = api.mihomo_ss_dump()
    assert item.cipher == cipher and not hasattr(item, "keys") and item.udp
    check(api.mihomo_session_outbound_add_del(is_add=True, name="local"))
    check(api.mihomo_group_add_del(is_add=True, name="media"))
    check(api.mihomo_group_member_add_del(is_add=True, **MEMBER))
    check(api.mihomo_group_select(**MEMBER))
    check(api.mihomo_fib_rule_add_del(is_add=True, **RULE))
    for i, network in enumerate(("192.0.2", "203.0.113", "203.0.113")):
        cli(f"create packet-generator interface pg{i}")
        if i == 2:
            cli("set int ip table pg2 101")
        cli(f"set int ip address pg{i} {network}.1/24")
        cli(f"set int state pg{i} up")
        cli(f"set ip neighbor pg{i} {network}.2 02:00:00:00:02:02 static")
    return cfg


def remove(api):
    check(api.mihomo_fib_rule_add_del(is_add=False, **RULE))
    check(api.mihomo_group_member_add_del(is_add=False, **MEMBER))
    check(api.mihomo_group_add_del(is_add=False, name="media"))
    check(api.mihomo_session_outbound_add_del(is_add=False, name="local"))
    check(api.mihomo_ss_add_del(is_add=False, name="local"))
    assert not list(api.mihomo_ss_dump())
