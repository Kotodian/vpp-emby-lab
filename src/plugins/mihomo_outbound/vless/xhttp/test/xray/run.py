#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run from the VPP root with peer.py dependencies and Xray-core cb0b20e.

PYTHONPATH=src/vpp-api/python:/home/lqk/build/vpp-emby-lab/deps/python \
  python3 -B src/plugins/mihomo_outbound/vless/xhttp/test/xray/run.py \
  build-root/build-m12m13-check /home/lqk/src/Xray-core \
  /home/lqk/build/vpp-emby-lab/M15.1/xray-peer
"""

import argparse
import os
import re
import select
import socket
import subprocess
import sys
import tempfile
from functools import partial
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import peer


class Bridge(peer.Peer):
    """Relay the PG TCP payload unchanged. Only Xray terminates TLS."""

    def __init__(self, root, mode, cli, worker, upstream):
        super().__init__(root, mode, cli, worker)
        self.upstream = upstream

    def process(self):
        self.upstream.sendall(self.rx.read())

    def pump(self):
        if select.select([self.upstream], [], [], 0)[0]:
            data = self.upstream.recv(16384)
            if data:
                self.tx.write(data)
        super().pump()


def exercise(api, root, mode, worker, stats, server):
    def cli(command):
        result = api.cli_inband(cmd=command)
        assert result.retval == 0, (command, result)
        return result.reply

    cli("session enable")
    cli("create packet-generator interface pg0")
    cli("set int ip address pg0 192.0.2.1/24")
    cli("set int state pg0 up")
    cli("set ip neighbor pg0 192.0.2.2 02:00:00:00:02:02 static")
    owner = 2 if worker else 0

    def result():
        return cli("test mihomo xhttp result")

    trace = server.parent / f"{mode}-{owner}.log"
    with trace.open("w") as log, subprocess.Popen(
        [server],
        cwd=root,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=log,
        env=dict(os.environ, GODEBUG="http2debug=2"),
    ) as proc:
        try:
            # Xray also writes startup messages to stdout.
            port = next((int(line) for line in proc.stdout if line.strip().isdigit()), None)
            assert port, trace
            with socket.create_connection(("127.0.0.1", port), timeout=5) as upstream:
                bridge = Bridge(root, mode, cli, worker, upstream)
                cli(f"packet-generator capture pg0 pcap {bridge.capture}")
                command = "test mihomo xhttp open 192.0.2.2 443 test.example /lab 100003"
                cli(command)
                stats.check_capacity()
                if mode == "chain":
                    bridge.until(lambda: "event 4 " in result())
                    assert "sent 0 received 0 errors 0" in result()
                    assert sum(stats.values("failed")) == 1 and stats.drained()
                else:
                    bridge.until(lambda: "event 3 " in result(), 10)
                    cli(command + f" on {owner}")
                    bridge.until(lambda: result().count("event 3 ") == 2, 10)
                    report = result()
                    expected = f"owner {owner} event 3 sent 100003 received 100003 errors 0"
                    assert report.count(expected) == 2, report
                    stats.check_owner(parents=1, streams=0, peak_parents=1, peak_streams=2, reused=1)
                print(mode, result())
        finally:
            proc.stdin.close()
            proc.wait(timeout=5)
        assert proc.returncode == 0, trace
    check_http2(trace, mode)


def check_http2(trace, mode):
    # Go 1.27 logs the decoded headers before dispatching to ListenXH.
    log = trace.read_text()
    headers = re.findall(r'decoded hpack field .*?"([^"]+)" = "([^"]+)"', log)
    if mode == "chain":
        assert not headers and "http2: server connection" not in log, trace
        return
    assert log.count("http2: server connection") == 1, trace

    def values(field):
        return [value for name, value in headers if name == field]

    assert values(":method") == ["GET", "POST", "POST", "POST", "POST"] * 2, trace
    assert values(":authority") == ["test.example"] * 10, trace
    assert values(":scheme") == ["https"] * 10, trace
    paths = values(":path")
    assert len(paths) == 10 and paths[0] != paths[5], paths
    for start in (0, 5):
        base = paths[start]
        assert re.fullmatch(r"/lab/[a-f0-9-]{36}", base), base
        assert paths[start + 1 : start + 5] == [f"{base}/{i}" for i in range(4)], paths
    lengths = values("content-length")
    assert lengths == ["32768", "32768", "32768", "1699"] * 2, lengths
    print("H2 POST lengths", lengths)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("xray", type=Path)
    parser.add_argument("work", type=Path)
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    server = work / "server"
    os.environ["TMPDIR"] = str(work)
    subprocess.run(
        ["go", "build", "-mod=readonly", "-o", server, HERE / "server.go"],
        cwd=args.xray,
        check=True,
        env=dict(os.environ, GOCACHE=str(work / "cache"), GOPROXY="off"),
    )
    # peer.run creates its runtime directory next to the build outputs.
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        build = args.build.resolve()
        for entry in [build / "bin", build / "CMakeFiles", *build.glob("lib*")]:
            (Path(tmp) / entry.name).symlink_to(entry)
        with patch.object(peer, "exercise", partial(exercise, server=server)):
            for worker in (0, 1):
                for mode in ("ok", "chain"):
                    peer.run(Path(tmp), mode, worker)


if __name__ == "__main__":
    main()
