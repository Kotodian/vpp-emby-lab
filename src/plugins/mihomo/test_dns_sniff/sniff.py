# SPDX-License-Identifier: Apache-2.0
"""Use the existing VLESS PG bridge and an Xray peer confined to loopback."""

import re
import select
import ssl
import sys
from pathlib import Path
from unittest.mock import patch

from lab import instance

sys.path.insert(
    0, str(Path(__file__).resolve().parents[2] / "mihomo_outbound/vless/test/xray")
)
import endpoint
import policy
from run import Bridges, Client, drain, peer

DOMAIN = "media.example"
HTTP = b"GET / HTTP/1.1\r\nHost: media.example:8080\r\n\r\n"


def hello():
    context = ssl.create_default_context()
    context.set_alpn_protocols(["h2", "http/1.1"])
    output = ssl.MemoryBIO()
    tls = context.wrap_bio(ssl.MemoryBIO(), output, server_hostname=DOMAIN)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        return output.read()
    raise AssertionError("expected ClientHello")


def exchange(lab, bridge, echo, sport, data, split, outcome):
    port = echo.getsockname()[1]
    client = Client(bridge, port, sport)
    opened = lab.count("vless/opened")
    before = lab.count("sniff/" + outcome)
    client.send("S")
    client.until(lambda: client.ack)
    client.worker = 0
    client.send("PA", data[:split])
    assert lab.count("vless/opened") == opened
    assert not select.select([echo], [], [], 0)[0]
    if split < len(data):
        # Send the final fragment via the original worker.
        client.worker = bridge.worker
        client.send("PA", data[split:])
    client.until(lambda: select.select([echo], [], [], 0)[0])
    assert lab.count("sniff/" + outcome) == before + 1
    with echo.accept()[0] as server:
        received = bytearray()
        while len(received) < len(data):
            client.until(lambda: select.select([server], [], [], 0)[0])
            chunk = server.recv(16384)
            assert chunk
            received.extend(chunk)
        assert received == data
        server.sendall(data)
        client.until(lambda: len(client.data) >= len(data))
        assert client.data == data
    client.until(lambda: client.closed)
    assert client.closed == "fin"
    lab.cli("packet-generator capture pg1 disable")
    client.until(
        lambda: not list(lab.api.sfdp_session_dump())
        and not re.search(r"pairs [1-9]", lab.cli("show mihomo session"))
    )
    print(outcome, len(data), "bytes", flush=True)


def check_sniff(build, root, workers, daemon, xray):
    trace = root / "trace.log"
    original = endpoint.config

    def routes(root, port, target_port, network):
        config = original(root, port, target_port, network)
        rules = config["routing"]["rules"]
        rules.insert(
            0,
            dict(
                domain=["full:" + DOMAIN],
                port=str(target_port),
                network=network,
                outboundTag="echo",
            ),
        )
        return config

    initial = policy.yaml("/lab").split("rules:")[0] + """rules:
  - DOMAIN-SUFFIX,example,media
  - DOMAIN,media.example,REJECT
  - MATCH,REJECT
"""
    with patch.object(endpoint, "config", routes), endpoint.endpoint(
        root, xray, trace
    ) as (echo, upstream), instance(build, root, workers, daemon, initial) as lab:
        port = echo.getsockname()[1]
        lab.network()
        config = initial + f"""sniffer:
  enable: true
  override-destination: false
  skip-dst-address: [192.0.2.0/24, '2001:db8::/32']
  skip-domain: [+.push.apple.com]
  sniff:
    HTTP: {{ports: [{port}]}}
    TLS: {{ports: [{port}], override-destination: true}}
"""
        lab.configure(config)
        (item,) = lab.api.mihomo_sniff_dump()
        assert item.config.enable and item.config.parse_pure_ip
        assert not list(lab.api.mihomo_dns_resolver_dump())
        assert not list(lab.api.mihomo_dns_intercept_dump())
        assert not list(lab.api.mihomo_fakeip_dump())
        bridge = Bridges(root, lab.cli, lab.worker, upstream)
        stats = peer.Counters(root, lab.worker)
        try:
            tls = hello()
            exchange(lab, bridge, echo, 4100, HTTP, HTTP.index(b"media") + 2, "http")
            exchange(
                lab, bridge, echo, 4101, tls, tls.index(DOMAIN.encode()) + 3, "tls"
            )
            # An HTTP Host selects the proxy but preserves the IP destination.
            # The same port's TLS override sends the SNI to the proxy.
            assert lab.count("sniff/override") == 1
            fallback = config.replace("MATCH,REJECT", "MATCH,media")
            lab.configure(fallback)
            partial = b"GET / HTTP/1.1\r\nHo"
            exchange(lab, bridge, echo, 4102, partial, len(partial), "timeout")
            # A skipped SNI must reach MATCH, even with an earlier rejecting rule.
            skipped = fallback.replace(
                "DOMAIN-SUFFIX,example,media", "DOMAIN-SUFFIX,example,REJECT"
            )
            lab.configure(skipped.replace("+.push.apple.com", "+.example"))
            exchange(
                lab, bridge, echo, 4103, tls, tls.index(DOMAIN.encode()) + 3, "miss"
            )
            assert lab.count("sniff/alpn") == 1
            assert lab.count("sniff/override") == 1
            assert lab.count("vless/opened") == lab.count("vless/closed") == 4
            drain(bridge, stats)
        finally:
            stats.segment.disconnect()
            bridge.close()
    log = trace.read_text()
    targets = re.findall(rf"accepted tcp:([^: ]+):{port} \[echo\]", log)
    assert targets == [
        endpoint.TARGET,
        DOMAIN,
        endpoint.TARGET,
        endpoint.TARGET,
    ], targets
