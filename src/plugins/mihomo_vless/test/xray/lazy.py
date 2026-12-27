#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run lazy.py BUILD XRAY MIHOMOD with a nested group and a live HTTPS peer."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time

from endpoint import endpoint
from https_probe import serve
from policy import check, yaml
from run import Bridges, instance


def run(build, binary, daemon, workers):
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(1) as pool:
        root = Path(tmp)
        with endpoint(root, binary, root / "trace", probe=True) as (
            listener,
            upstream,
        ), instance(build, root, workers) as api:

            def cli(cmd):
                reply = api.cli_inband(cmd=cmd)
                check(reply)
                return reply.reply

            cli("session enable")
            cli("create packet-generator interface pg0")
            cli("set int ip address pg0 192.0.2.1/24")
            cli("set int state pg0 up")
            cli("set ip neighbor pg0 192.0.2.2 02:00:00:00:02:02 static")
            worker = int(bool(workers))
            bridge = Bridges(root, cli, worker, upstream)
            port = listener.getsockname()[1]
            config = root / "config.yaml"
            config.write_text(yaml("/lab").split("proxy-groups:")[0] + f"""proxy-groups:
  - name: active
    type: url-test
    interval: 2
    lazy: true
    timeout: 1600
    max-failed-times: 1
    url: 'https://health.example:{port}/check?q=1'
    expected-status: 204
    proxies: [local]
  - name: outer
    type: select
    proxies: [active]
rules: ['IP-CIDR,198.51.100.0/24,outer,no-resolve', 'MATCH,REJECT']
""")
            log = root / "daemon.log"
            with log.open("w") as output, subprocess.Popen(
                [daemon, "-socket", root / "api.sock", "-config", config],
                cwd=root,
                stdout=output,
                stderr=subprocess.STDOUT,
            ) as proc:

                def wait(condition, timeout=5):
                    deadline = time.monotonic() + timeout
                    while not condition():
                        bridge.pump()
                        assert (
                            proc.poll() is None and time.monotonic() < deadline
                        ), log.read_text()
                        time.sleep(0.002)

                def usage():
                    return {r.name: r.idle_ms for r in api.mihomo_group_usage_dump()}

                def active():
                    return (
                        next(
                            g for g in api.mihomo_group_lb_dump() if g.group == "active"
                        )
                        .members[0]
                        .active
                    )

                def response(future):
                    wait(future.done)
                    names, request = future.result()
                    assert names == ["health.example"], names
                    assert request.startswith(b"HEAD /check?q=1 HTTP/1.1\r\n"), request
                    assert (
                        f"\r\nHost: health.example:{port}\r\n".encode() in request
                    ), request

                try:
                    response(pool.submit(serve, root, listener, status=204))
                    proc.send_signal(signal.SIGHUP)
                    wait(lambda: re.search(r"rules=2 .*writes=0 ", log.read_text()))
                    # Neither a reload nor the probe itself counts as group use.
                    failed = pool.submit(serve, root, listener, status=503)
                    idle = time.monotonic() + 2.4
                    wait(lambda: time.monotonic() >= idle)
                    assert not failed.done() and active()
                    assert usage()["active"] == usage()["outer"] == (1 << 64) - 1
                    cli("create packet-generator interface pg1")
                    cli("set int ip table pg1 101")
                    cli("set int ip address pg1 203.0.113.1/24")
                    cli("set int state pg1 up")
                    for sport, expected in ((5502, False), (5503, True)):
                        future = (
                            pool.submit(serve, root, listener, status=204)
                            if expected
                            else failed
                        )
                        cli(
                            f"packet-generator new {{ name flow{sport} limit 1 worker {worker} "
                            "node ip4-input size 64-64 interface pg1 data { "
                            f"UDP: 203.0.113.2 -> 198.51.100.42 UDP: {sport} -> 1234 incrementing 100 }} }}"
                        )
                        cli(f"packet-generator enable-stream flow{sport}")
                        wait(
                            lambda: all(
                                usage()[name] < 1000 for name in ("active", "outer")
                            )
                        )
                        response(future)
                        wait(lambda: active() == expected)
                    config.write_text("proxies: []\nproxy-groups: []\nrules: []\n")
                    proc.send_signal(signal.SIGHUP)
                    wait(lambda: not usage() and not list(api.mihomo_vless_dump()))
                    print("PASS lazy HTTPS", workers, flush=True)
                finally:
                    proc.terminate()
                    bridge.close()


if __name__ == "__main__":
    build, binary, daemon = [Path(arg).resolve() for arg in sys.argv[1:]]
    for workers in (0, 2):
        run(build, binary, daemon, workers)
