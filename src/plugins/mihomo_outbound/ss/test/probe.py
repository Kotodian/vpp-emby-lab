#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run probe.py BUILD SS-FORWARD using PG and a loopback-only HEAD server."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import re
import socket
import tempfile
import time

from sspeer import check, configure, remove, server
from tcp import Bridge
from endpoint import certificate
from https_probe import serve
from run import instance


def plain(listener):
    with listener.accept()[0] as conn:
        conn.settimeout(5)
        request = b""
        while b"\r\n\r\n" not in request:
            data = conn.recv(4096)
            assert data and len(request) < 8192
            request += data
        conn.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")
        return [], request


def run(build, binary, workers, tls):
    keys = os.urandom(16)
    with tempfile.TemporaryDirectory() as tmp, socket.create_server(
        ("127.0.0.1", 0)
    ) as listener:
        root = Path(tmp)
        certificate(root, probe=True)
        listener.settimeout(5)
        target = f"127.0.0.1:{listener.getsockname()[1]}"
        with server(binary, 1, keys, "health.example:9000", target) as (
            upstream,
            proc,
        ), instance(build, root, workers) as api, socket.create_connection(
            upstream, timeout=5
        ) as sock, ThreadPoolExecutor(
            1
        ) as pool:

            def cli(command):
                reply = api.cli_inband(cmd=command)
                check(reply)
                return reply.reply

            configure(api, cli, 1, keys)
            bridge = Bridge(cli, root, int(bool(workers)), sock, False)
            future = (
                pool.submit(serve, root, listener)
                if tls
                else pool.submit(plain, listener)
            )
            check(
                api.mihomo_probe_start(
                    id=1,
                    outbound="local",
                    host="health.example",
                    path="/ready",
                    port=9000,
                    tls=tls,
                    timeout_ms=4000,
                )
            )
            deadline = time.monotonic() + 6
            while True:
                bridge.pump()
                reply = api.mihomo_probe_get(id=1)
                check(reply)
                if reply.state:
                    break
                assert time.monotonic() < deadline
                time.sleep(0.002)
            assert reply.state == 1 and reply.status == (599 if tls else 204), reply
            names, request = future.result()
            assert names == (["health.example"] if tls else [])
            assert request.startswith(b"HEAD /ready HTTP/1.1\r\n")
            assert b"\r\nHost: health.example:9000\r\n" in request
            assert proc.stdout.readline().strip() == "tcp health.example:9000"
            while re.search(r"pairs [1-9]", cli("show mihomo session")):
                assert time.monotonic() < deadline
                time.sleep(0.01)
            remove(api)
            print("PASS", workers, "HTTPS" if tls else "HTTP", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    for workers in (0, 2):
        for tls in (False, True):
            run(args.build.resolve(), args.binary, workers, tls)
