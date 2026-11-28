#!/bin/bash
# Dump everything needed to debug the LB datapath into one file.
set -u
ROOT=/opt/vpp
VCTL="$ROOT/bin/vppctl -s /run/vpp-lb/cli.sock"
OUT=/var/log/vpp-lb/diag.log
d() { timeout 10 "$@" 2>&1; }
{
  echo "################ $(date -Is) ################"
  echo "=== show interface ===";      d $VCTL show interface
  echo "=== show hardware-interfaces ==="; d $VCTL show hardware-interfaces
  echo "=== show ip fib ===";         d $VCTL show ip fib
  echo "=== show ip neighbor ===";    d $VCTL show ip neighbor
  echo "=== backend pool ===";       cat /etc/vpp-lb/backends.conf
  echo "=== show lb vip verbose ==="; d $VCTL show lb vip verbose
  echo "=== show nat44 summary ==="; d $VCTL show nat44 summary
  echo "=== show nat44 static mappings ==="; d $VCTL show nat44 static mappings
  echo "=== show nat44 sessions ==="; d $VCTL show nat44 sessions
  echo "=== show errors ===";         d $VCTL show errors
  echo "=== show node counters ===";  d $VCTL show node counters
  echo "=== show ip punt redirect ==="; d $VCTL show ip punt redirect
  echo "=== host links ===";          ip -s -br link | sed -n 1,40p
  echo "=== host vpp-punt ===";       ip -s link show vpp-punt
  echo "=== host addr ===";           ip -br addr
  echo "=== host route ===";          ip route
} >> "$OUT" 2>&1
