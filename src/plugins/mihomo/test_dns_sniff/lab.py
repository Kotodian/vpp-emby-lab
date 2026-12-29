# SPDX-License-Identifier: Apache-2.0
"""Private no-pci VPP with a resident mihomod. Only PG injects traffic."""

import os
import re
import signal
import subprocess
import time
from contextlib import contextmanager

from vpp_papi import VPPApiClient
from vpp_papi.vpp_stats import VPPStats

EMPTY = "proxies: []\nproxy-groups: []\nrules: []\n"


def wait(predicate, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.01)
    raise AssertionError(f"timed out waiting for {predicate}")


@contextmanager
def running(root, command, name):
    with (root / name).open("w") as log, subprocess.Popen(
        command, cwd=root, stdout=log, stderr=subprocess.STDOUT
    ) as proc:
        try:
            yield proc
            assert proc.poll() is None, (name, proc.returncode)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


class Lab:
    def __init__(self, api, root, workers):
        self.api = api
        self.root = root
        self.worker = int(bool(workers))
        self.stats = VPPStats(socketname=str(root / "stats.sock"))
        self.config = root / "policy.yaml"
        self.log = root / "mihomod.log"

    def cli(self, command):
        result = self.api.cli_inband(cmd=command)
        assert result.retval == 0, (command, result)
        return result.reply

    def count(self, name):
        return sum(row[0] for row in self.stats.get_counter(f"/mihomo/{name}"))

    def sync(self, content):
        pos = self.log.stat().st_size
        self.config.write_text(content)
        self.daemon.send_signal(signal.SIGHUP)

        def result():
            assert self.daemon.poll() is None
            return re.search(r"writes=(\d+) unmanaged=", self.log.read_text()[pos:])

        return int(wait(result)[1])

    def configure(self, content):
        assert self.sync(content) > 0
        assert self.sync(content) == 0

    def network(self):
        for i, network in enumerate(("192.0.2", "203.0.113", "203.0.113")):
            self.cli(f"create packet-generator interface pg{i}")
            if i >= 2:
                self.cli(f"set int ip table pg{i} 101")
            self.cli(f"set int ip address pg{i} {network}.1/24")
            self.cli(f"set int state pg{i} up")
            self.cli(f"set ip neighbor pg{i} {network}.2 02:00:00:00:02:02 static")

    def release(self):
        self.cli("set int ip address pg2 203.0.113.1/24 del")
        self.cli("set int ip table pg2 0")
        self.configure(EMPTY)
        if hasattr(self.api, "mihomo_ruleset_get"):
            snapshot = self.api.mihomo_ruleset_get(table_id=101)
            assert not snapshot.retval
            assert not (snapshot.domain_count or snapshot.policy_count or snapshot.fib_count)
        for dump in (
            self.api.mihomo_rule_dump,
            self.api.mihomo_domain_policy_dump,
            self.api.mihomo_domain_table_dump,
            self.api.mihomo_dns_intercept_dump,
            self.api.mihomo_fakeip_dump,
            self.api.mihomo_dns_resolver_dump,
            self.api.mihomo_session_outbound_dump,
            self.api.mihomo_vless_dump,
            self.api.sfdp_tenant_dump,
            self.api.sfdp_session_dump,
        ):
            assert not list(dump()), dump
        assert not any(d.config.enable for d in self.api.mihomo_sniff_dump())


@contextmanager
def instance(build, root, workers, daemon, initial):
    plugins = next(build.glob("lib*/**/vpp_plugins/mihomo_plugin.so")).parent
    sock = root / "api.sock"
    names = (
        "acl sfdp_services dpdk http tlspicotls mihomo mihomo_session "
        "mihomo_dns mihomo_vless"
    )
    enabled = " ".join(f"plugin {n}_plugin.so {{ enable }}" for n in names.split())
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
    if (root / "cert.pem").exists():
        config += f"tls {{ ca-cert-path {root}/cert.pem }}\n"
    if workers:
        main, first, second = sorted(os.sched_getaffinity(0))[:3]
        config += f"cpu {{ main-core {main} corelist-workers {first},{second} }}"
    with running(root, [build / "bin/vpp", *config.split()], "vpp.log") as proc:
        wait(lambda: sock.exists() or proc.poll() is not None)
        assert proc.poll() is None
        files = (build / "CMakeFiles").rglob("*.api.json")
        client = VPPApiClient(
            apifiles=[str(f) for f in files], server_address=str(sock)
        )
        client.connect("dns-sniff-test")
        lab = Lab(client.api, root, workers)
        try:
            lab.cli("session enable")
            lab.stats.connect()
            lab.config.write_text(initial)
            command = [daemon, "-socket", sock, "-config", lab.config]
            with running(root, command, lab.log.name) as lab.daemon:
                wait(
                    lambda: " unmanaged=" in lab.log.read_text()
                    or lab.daemon.poll() is not None
                )
                assert lab.daemon.poll() is None
                if hasattr(lab.api, "mihomo_ruleset_get"):
                    snapshot = lab.api.mihomo_ruleset_get(table_id=101)
                    assert not snapshot.retval
                    assert snapshot.fib_count or list(lab.api.mihomo_rule_dump())
                yield lab
                lab.release()
        except Exception:
            if proc.poll() is None:
                for command in (
                    "show errors",
                    "show mihomo flows",
                    "show mihomo session",
                    "show session verbose",
                ):
                    print(lab.cli(command))
            raise
        finally:
            lab.stats.disconnect()
            client.disconnect()
