# SPDX-License-Identifier: Apache-2.0
"""Real Xray inbound and a loopback-only TCP or UDP target for the PG test."""

import base64
import json
import os
import re
import socket
import subprocess
import threading
import time
from contextlib import contextmanager
from uuid import UUID

USER = UUID("12345678-1234-4234-8234-123456789abc")
TARGET = "198.51.100.42"


def keypair(binary):
    result = subprocess.check_output(
        [binary, "mlkem768"], text=True, stderr=subprocess.DEVNULL
    )
    fields = dict(line.split(": ", 1) for line in result.splitlines() if ": " in line)
    public = base64.urlsafe_b64decode(fields["Client"] + "=")
    assert len(public) == 1184
    return public, "mlkem768x25519plus.native.600s." + fields["Seed"]


def record_trace(pipe, trace, ready, encrypted):
    # Filter DATA frames and user IDs before writing any Xray debug output.
    with pipe, trace.open("w") as output:
        for line in pipe:
            if "listening tcp for XHTTP" in line:
                ready.set()
            if "data=" in line:
                continue
            if not encrypted:
                output.write(re.sub(r"(user id:).*", r"\1 [redacted]", line))
                continue
            match = re.search(
                r'decoded hpack field .*?"(:method|:path|content-length)" = "([^"]+)"',
                line,
            )
            if match:
                print(*match.groups(), file=output)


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


def certificate(root, probe=False):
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


@contextmanager
def endpoint(
    root, binary, trace, target_port=None, *, udp=False, probe=False, decryption="none"
):
    certificate(root, probe)
    if udp:
        echo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        echo.bind(("127.0.0.1", 0))
        echo.setblocking(False)
    else:
        echo = socket.create_server(("127.0.0.1", 0))
    with echo:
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
        encrypted = decryption != "none"
        settings["inbounds"][0]["settings"]["decryption"] = decryption
        (root / "server.json").write_text(json.dumps(settings))
        with subprocess.Popen(
            [binary, "run", "-c", "server.json"],
            cwd=root,
            stdout=subprocess.PIPE,
            text=True,
            errors="replace",
            stderr=subprocess.STDOUT,
            env=dict(os.environ, GODEBUG="http2debug=2"),
        ) as proc:
            ready = threading.Event()
            reader = threading.Thread(
                target=record_trace, args=(proc.stdout, trace, ready, encrypted)
            )
            reader.start()
            try:
                deadline = time.monotonic() + 5
                while not ready.wait(0.02):
                    assert proc.poll() is None and time.monotonic() < deadline, trace
                yield echo, ("127.0.0.1", port)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                reader.join()
