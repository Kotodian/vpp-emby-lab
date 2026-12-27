# SPDX-License-Identifier: Apache-2.0
"""Call the native test plugin and read per-thread VPP counters."""

import time
from types import SimpleNamespace

from vpp_papi.vpp_stats import VPPStats


class Probe:
    def __init__(self, api, root, workers):
        self.api = api
        self.thread = int(bool(workers))
        self.segment = VPPStats(socketname=str(root / "stats.sock"))

    def __enter__(self):
        self.segment.connect()
        return self

    def __exit__(self, *args):
        self.segment.disconnect()

    def cli(self, args):
        reply = self.api.cli_inband(cmd=f"test mihomo dns {args}")
        assert reply.retval == 0, reply
        return reply.reply.strip()

    def start(self, name, lookup_only=False, resolver_id=0xFFFFFFFF, thread=None):
        if thread is None:
            thread = self.thread
        self.cli(f"{thread} {resolver_id} {int(lookup_only)} {name}")

    def result(self):
        deadline = time.monotonic() + 3
        while (reply := self.cli("result")) == "pending":
            assert time.monotonic() < deadline
            time.sleep(0.001)
        rv, state, address, remaining = reply.split()
        return SimpleNamespace(
            retval=int(rv),
            state=int(state),
            address=address,
            remaining_ms=int(remaining),
        )

    def resolve(self, *args, **kwargs):
        self.start(*args, **kwargs)
        return self.result()

    def values(self, name):
        return [row[0] for row in self.segment.get_counter(f"/mihomo/dns/{name}")]

    def stats(self):
        names = (
            "queries joined hits resolved expired timeouts late invalid "
            "failed full send_errors in_use pending peak"
        )
        return SimpleNamespace(
            **{name: sum(self.values(name)) for name in names.split()}
        )
