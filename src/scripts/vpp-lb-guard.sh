#!/bin/bash
# Safety net for the DPDK takeover of eth0.
#
# The liveness probe MUST be end-to-end. A probe to our own IP is worthless:
# while VPP owns 194.147.100.232 on the punt tap the kernel answers it over
# loopback even when the whole VPP datapath is dead (that is exactly how the
# box got locked out on 2026-10-27).
set -u

ROOT=/opt/vpp
VCTL="$ROOT/bin/vppctl -s /run/vpp-lb/cli.sock"
MARKER=/run/vpp-lb/armed
LOG=/var/log/vpp-lb-guard.log
SETTLE=45      # seconds to ignore right after arming
FAILS=0

log() { echo "$(date -Is) $*" >> "$LOG"; }

# can we actually reach the outside world through VPP?
net_ok() {
  local t
  for t in 1.1.1.1:443 8.8.8.8:53 9.9.9.9:53; do
    timeout 3 bash -c "</dev/tcp/${t%:*}/${t#*:}" >/dev/null 2>&1 && return 0
  done
  return 1
}

log "guard started"
while :; do
  sleep 10
  [ -f "$MARKER" ] || { FAILS=0; continue; }

  armed_at=$(stat -c %Y "$MARKER" 2>/dev/null || echo 0)
  now=$(date +%s)
  if [ $((now - armed_at)) -lt "$SETTLE" ]; then continue; fi

  if net_ok; then
    [ "$FAILS" -ne 0 ] && log "guard: connectivity back after $FAILS failures"
    FAILS=0
  else
    FAILS=$((FAILS+1))
    log "guard: end-to-end probe failed ($FAILS/2)"
    if [ "$FAILS" -ge 2 ]; then
      log "guard: datapath dead -> rolling eth0 back to kernel"
      /usr/local/sbin/vpp-lb-stop.sh >> "$LOG" 2>&1 || true
      FAILS=0
    fi
  fi
done
