# SPDX-License-Identifier: Apache-2.0
"""Real Xray inbound and a loopback-only TCP or UDP target for the PG test."""

import json
import os
import re
import socket
import subprocess
import time
from contextlib import contextmanager
from uuid import UUID

USER = UUID("12345678-1234-4234-8234-123456789abc")
TARGET = "198.51.100.42"


def config(root, port, target_port, network="tcp"):
    return {
        "log": {"loglevel": "info"},
        "policy": {"levels": {"0": {"uplinkOnly": 1}}},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "vless",
                "settings": {"clients": [{"id": str(USER)}], "decryption": "none"},
                "streamSettings": {
                    "network": "xhttp",
                    "security": "tls",
                    "tlsSettings": {
                        "alpn": ["h2"],
                        "rejectUnknownSni": True,
                        "certificates": [
                            {
                                "certificateFile": str(root / "cert.pem"),
                                "keyFile": str(root / "key.pem"),
                            }
                        ],
                    },
                    "xhttpSettings": {
                        "host": "test.example",
                        "path": "/lab",
                        "mode": "packet-up",
                        "scMaxEachPostBytes": 32768,
                    },
                },
            }
        ],
        # Default deny. Even a malformed request cannot dial an external host.
        "outbounds": [
            {"tag": "deny", "protocol": "blackhole"},
            {
                "tag": "echo",
                "protocol": "freedom",
                "settings": {
                    "redirect": f"127.0.0.1:{target_port}",
                    "firewall": [
                        {
                            "action": "allow",
                            "ip": ["127.0.0.1/32"],
                            "port": str(target_port),
                        },
                        {"action": "block"},
                    ],
                },
            },
        ],
        "routing": {
            "rules": [
                {
                    "ip": [TARGET + "/32"],
                    "port": str(target_port),
                    "network": network,
                    "outboundTag": "echo",
                }
            ]
        },
    }


@contextmanager
def endpoint(root, binary, trace, target_port=None, *, udp=False, probe=False):
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
            "-days",
            "1",
            "-subj",
            "/CN=test.example",
            "-addext",
            "subjectAltName=DNS:test.example"
            + (f",DNS:health.example,IP:192.0.2.2,IP:{TARGET}" if probe else ""),
        ],
        cwd=root,
        stderr=subprocess.DEVNULL,
        check=True,
    )
    raw = root / "xray.log"
    if udp:
        echo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        echo.bind(("127.0.0.1", 0))
        echo.setblocking(False)
    else:
        echo = socket.create_server(("127.0.0.1", 0))
    with echo, raw.open("w") as log:
        with socket.create_server(("127.0.0.1", 0)) as reservation:
            port = reservation.getsockname()[1]
        settings = config(
            root, port, target_port or echo.getsockname()[1], "udp" if udp else "tcp"
        )
        if probe:
            settings["routing"]["rules"].append(
                dict(
                    domain=["full:health.example"],
                    port=str(echo.getsockname()[1]),
                    network="tcp",
                    outboundTag="echo",
                )
            )
        (root / "server.json").write_text(json.dumps(settings))
        with subprocess.Popen(
            [binary, "run", "-c", "server.json"],
            cwd=root,
            stdout=log,
            stderr=subprocess.STDOUT,
            env=dict(os.environ, GODEBUG="http2debug=2"),
        ) as proc:
            try:
                deadline = time.monotonic() + 5
                while "listening tcp for XHTTP" not in raw.read_text():
                    assert proc.poll() is None and time.monotonic() < deadline, trace
                    time.sleep(0.02)
                yield echo, ("127.0.0.1", port)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                # HTTP/2 DATA frames and rejection details can contain the user ID.
                with trace.open("w") as output:
                    for line in raw.read_text().splitlines():
                        if "data=" not in line:
                            print(
                                re.sub(r"(user id:).*", r"\1 [redacted]", line),
                                file=output,
                            )
