#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run from the VPP root with Scapy, OpenSSL and Xray-core as in mihomo_vless/test/xray.

PYTHONPATH=src/vpp-api/python python3 -B src/plugins/mihomo/test_dns_sniff/check.py \
    build-root/build-dsqa5 /path/to/mihomod /path/to/xray /path/to/work

The VPP build must include acl, sfdp_services, dpdk, http, tlsopenssl, mihomo,
mihomo_dns, mihomo_session and mihomo_vless. All VPP traffic stays on PG.
The Xray peer uses loopback only.
"""

import argparse
import tempfile
from pathlib import Path

from dns import check_dns
from sniff import check_sniff


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("mihomod", type=Path)
    parser.add_argument("xray", type=Path)
    parser.add_argument("work", type=Path)
    parser.add_argument("--workers", type=int, choices=(0, 2))
    parser.add_argument("--case", choices=("dns", "sniff"))
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    for workers in [args.workers] if args.workers is not None else [0, 2]:
        for case in [args.case] if args.case else ["dns", "sniff"]:
            with tempfile.TemporaryDirectory(dir=work) as tmp:
                root = Path(tmp)
                print(case, workers, flush=True)
                try:
                    params = args.build.resolve(), root, workers, args.mihomod.resolve()
                    if case == "dns":
                        check_dns(*params)
                    else:
                        check_sniff(*params, args.xray.resolve())
                except Exception:
                    for name in ("vpp.log", "mihomod.log", "trace.log"):
                        path = root / name
                        if path.exists():
                            print(name, path.read_text()[-3000:])
                    raise


if __name__ == "__main__":
    main()
