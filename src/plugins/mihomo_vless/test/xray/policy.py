# SPDX-License-Identifier: Apache-2.0
"""Configure the same Session selection with PAPI or a resident mihomod."""

import base64
import re
import signal
import subprocess
import time
from contextlib import contextmanager

from endpoint import USER

UPDATED = "/lab?rev=2"
MEMBER = dict(group="media", outbound="local")
RULE = dict(table_id=101, group="media", prefix="198.51.100.0/24")


def wait_for(condition, timeout=8):
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, condition
        time.sleep(0.02)


def check(reply):
    assert reply.retval == 0, reply.retval


def has_rules(api):
    if hasattr(api, "mihomo_ruleset_get"):
        snapshot = api.mihomo_ruleset_get(table_id=101)
        check(snapshot)
        if snapshot.fib_count or snapshot.policy_count or snapshot.domain_count:
            return True
    return bool(list(api.mihomo_rule_dump()))


def node(path, user, public_key=None):
    result = dict(
        name="local",
        server="192.0.2.2",
        port=443,
        hostname="test.example",
        path=path,
        uuid=user.bytes,
    )

    if public_key is not None:
        assert len(public_key) == 1184
        result.update(encryption=1, public_key=public_key)
    return result


def verify(api, path, user, public_key=None):
    (item,) = api.mihomo_vless_dump()
    for key, value in node(path, user, public_key).items():
        actual = getattr(item, key)
        assert (str(actual) if key == "server" else actual) == value, key


def configure(api, cli, user, xudp=False, public_key=None):
    cli("ip table add 101")
    cli("sfdp tenant add 101 context 101")
    for direction in ("forward", "reverse"):
        cli(
            f"set sfdp services tenant 101 sfdp-l4-lifecycle mihomo-output-ip4 {direction}"
        )
    check(
        api.mihomo_vless_add_del(
            is_add=True, xudp=xudp, **node("/lab", user, public_key)
        )
    )
    check(api.mihomo_session_outbound_add_del(is_add=True, name="local"))
    check(api.mihomo_group_add_del(is_add=True, name="media"))
    check(api.mihomo_group_member_add_del(is_add=True, **MEMBER))
    check(api.mihomo_group_select(**MEMBER))
    check(api.mihomo_fib_rule_add_del(is_add=True, **RULE))


def remove(api):
    check(api.mihomo_fib_rule_add_del(is_add=False, **RULE))
    check(api.mihomo_group_member_add_del(is_add=False, **MEMBER))
    check(api.mihomo_group_add_del(is_add=False, name="media"))
    check(api.mihomo_session_outbound_add_del(is_add=False, name="local"))
    check(api.mihomo_vless_add_del(is_add=False, name="local"))
    assert not list(api.mihomo_vless_dump())


def yaml(path, xudp=False, public_key=None):
    mode = "packet-up"
    encryption = "none"
    if public_key is not None:
        mode = "auto"
        encoded = base64.urlsafe_b64encode(public_key).rstrip(b"=").decode()
        encryption = "mlkem768x25519plus.native.0rtt." + encoded
    udp = "    udp: true\n" if xudp else ""
    return f"""proxies:
  - name: local
    type: vless
{udp}    server: 192.0.2.2
    port: 443
    uuid: {USER}
    tls: true
    alpn: [h2]
    skip-cert-verify: false
    servername: test.example
    network: xhttp
    xhttp-opts: {{mode: {mode}, path: "{path}"}}
    encryption: {encryption}
proxy-groups:
  - {{name: media, type: select, proxies: [local, REJECT]}}
rules:
  - IP-CIDR,198.51.100.0/24,media,no-resolve
"""


@contextmanager
def policy(api, cli, root, daemon, log, user, xudp=False, public_key=None):
    if not daemon:
        configure(api, cli, user, xudp, public_key)
        yield None
        remove(api)
        return

    config = root / "config.yaml"
    config.write_text(yaml("/lab", xudp, public_key))
    with log.open("w") as output, subprocess.Popen(
        [daemon.resolve(), "-socket", root / "api.sock", "-config", config],
        cwd=root,
        stdout=output,
        stderr=subprocess.STDOUT,
    ) as proc:

        def reload(content):
            config.write_text(content)
            proc.send_signal(signal.SIGHUP)

        def busy():
            reload(yaml(UPDATED, xudp, public_key))
            wait_for(
                lambda: re.search(r"vless/local: .*\(-155\).*writes=0", log.read_text())
            )

        try:
            wait_for(lambda: has_rules(api))
            if public_key is not None:
                original = yaml("/lab", xudp, public_key)
                offset = len(log.read_text())
                reload(original.replace("mode: auto", "mode: packet-up"))
                wait_for(lambda: "writes=0 " in log.read_text()[offset:])
                offset = len(log.read_text())
                reload(original.replace(".0rtt.", ".0rtt.!", 1))
                wait_for(lambda: "reload failed" in log.read_text()[offset:])
                verify(api, "/lab", user, public_key)
            yield busy
            reload("proxies: []\nproxy-groups: []\nrules: []\n")
            wait_for(
                lambda: not list(api.mihomo_vless_dump())
                and not list(api.sfdp_tenant_dump())
            )
            assert not has_rules(api)
            assert not list(api.mihomo_session_outbound_dump())
            assert re.search(r"rules=1 .*writes=1 ", log.read_text())
            assert str(USER) not in log.read_text()
            if public_key is not None:
                assert (
                    base64.urlsafe_b64encode(public_key)[:32].decode()
                    not in log.read_text()
                )
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


def update(api, busy, active, xudp=False, public_key=None):
    if busy:
        if active:
            busy()
        else:
            wait_for(lambda: any(n.path == UPDATED for n in api.mihomo_vless_dump()))
    else:
        if active:
            check(
                api.mihomo_vless_add_del(
                    is_add=True, xudp=xudp, **node("/lab", USER, public_key)
                )
            )
            assert api.mihomo_vless_add_del(is_add=False, name="local").retval == -155
        rv = api.mihomo_vless_add_del(
            is_add=True, xudp=xudp, **node(UPDATED, USER, public_key)
        ).retval
        assert rv == (-155 if active else 0), rv
    verify(api, "/lab" if active else UPDATED, USER, public_key)
