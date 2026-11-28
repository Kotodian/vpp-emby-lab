#!/bin/bash
set -u

ROOT=/opt/vpp
VPP=$ROOT/bin/vpp
VCTL="$ROOT/bin/vppctl -s /run/vpp-lb/cli.sock"
CONF=/etc/vpp-lb/startup.conf
HOST_IP=194.147.100.232
HOST_PLEN=24
GW=194.147.100.1
PORT=443
BACKENDS=/etc/vpp-lb/backends.conf
SETUPLOG=/var/log/vpp-lb/setup.log

export LD_LIBRARY_PATH=/opt/dpdk/lib/x86_64-linux-gnu:$ROOT/lib/x86_64-linux-gnu

mkdir -p /run/vpp-lb /var/log/vpp-lb /var/log/vpp
: > "$SETUPLOG"
log()  { echo "$(date -Is) $*" | tee -a "$SETUPLOG"; }
FAILED=0

# One address and weight (0..100) per line; weight 0 drains new flows.
# Validate the complete pool before taking the NIC away from Linux.
backend_addresses=()
backend_weights=()
total_weight=0
if [ ! -r "$BACKENDS" ]; then
  log "FATAL: backend pool missing: $BACKENDS"
  exit 1
fi
while read -r address weight extra; do
  case "$address" in ''|\#*) continue ;; esac
  if [[ ! "$address" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] ||
     [[ ! "$weight" =~ ^[0-9]{1,3}$ ]] ||
     { [ -n "$extra" ] && [[ "$extra" != \#* ]]; }; then
    log "FATAL: expected backend IPv4 and weight 0..100: $address $weight $extra"
    exit 1
  fi
  IFS=. read -r -a octets <<< "$address"
  for octet in "${octets[@]}"; do
    if [ "$((10#$octet))" -gt 255 ]; then
      log "FATAL: invalid backend IPv4: $address"
      exit 1
    fi
  done
  if [ "$((10#$weight))" -gt 100 ] || [ "$address" = "$HOST_IP" ]; then
    log "FATAL: invalid backend or weight: $address $weight"
    exit 1
  fi
  for existing in "${backend_addresses[@]}"; do
    if [ "$existing" = "$address" ]; then
      log "FATAL: duplicate backend: $address"
      exit 1
    fi
  done
  backend_addresses+=("$address")
  backend_weights+=("$((10#$weight))")
  total_weight=$((total_weight + 10#$weight))
done < "$BACKENDS"
if [ "$total_weight" -eq 0 ]; then
  log "FATAL: backend pool must have at least one positive weight"
  exit 1
fi

# vc <cmd...> : run one vppctl command, log rc+output, mark FAILED on error
vc() {
  local out rc
  out=$($VCTL "$@" 2>&1); rc=$?
  printf '%s | rc=%d | %s | %s\n' "$(date -Is)" "$rc" "$*" "${out//$'\n'/; }" >> "$SETUPLOG"
  if [ $rc -ne 0 ]; then
    echo "vpp-lb: FAILED [$*] rc=$rc: $out" >&2
    FAILED=$((FAILED+1))
  fi
  return 0
}

# no stale marker: keep watchdog quiet while we reconfigure
rm -f /run/vpp-lb/armed

modprobe vfio >/dev/null 2>&1 || true
if [ -w /sys/module/vfio/parameters/enable_unsafe_noiommu_mode ]; then
  echo 1 > /sys/module/vfio/parameters/enable_unsafe_noiommu_mode 2>/dev/null || true
fi
modprobe vfio-pci >/dev/null 2>&1 || true
modprobe uio_pci_generic >/dev/null 2>&1 || true

# Roll back independently of this shell if bring-up stalls or SSH is lost.
# Cancel only after the live VPP path passes the gate below.
FALLBACK_UNIT="vpp-lb-fallback-$(date +%s)-$$"
if ! systemd-run --unit="$FALLBACK_UNIT" --on-active=240s \
  --timer-property=AccuracySec=1s /usr/local/sbin/vpp-lb-stop.sh >>"$SETUPLOG" 2>&1; then
  log "FATAL: could not arm independent fallback timer"
  exit 1
fi
log "fallback timer armed (240s): $FALLBACK_UNIT"

ip link set eth0 down >/dev/null 2>&1 || true
setsid nohup "$VPP" -c "$CONF" >>/var/log/vpp-lb/stdout 2>&1 </dev/null &
VPP_PID=$!
log "started vpp pid=$VPP_PID, waiting for cli"

for _ in $(seq 1 40); do
  $VCTL show version >/dev/null 2>&1 && break
  sleep 1
done

if ! $VCTL show version >/dev/null 2>&1; then
  log "VPP did not come up; last lines of stdout:"
  tail -n 40 /var/log/vpp-lb/stdout >> "$SETUPLOG" 2>&1
  /usr/local/sbin/vpp-lb-stop.sh >/dev/null 2>&1 || true
  exit 1
fi
log "vpp cli ready"

WAN_IF=$($VCTL show interface 2>/dev/null | awk '$1 ~ /^[A-Za-z]/ {print $1}' | grep -vE '^(Name|local0|loop0|punt0)$' | head -n 1)
if [ -z "$WAN_IF" ]; then
  log "no WAN interface after DPDK bind"
  tail -n 40 /var/log/vpp-lb/stdout >> "$SETUPLOG" 2>&1
  /usr/local/sbin/vpp-lb-stop.sh >/dev/null 2>&1 || true
  exit 1
fi
log "WAN interface: $WAN_IF"

########################################################################
# WAN interface + weighted Maglev L4 load balancer
#   VIP 194.147.100.232:443/tcp -> backend pool, target port 443
#
# lb_plugin chooses a backend for each new flow and retains flow affinity.
# NAT44 ED output SNAT makes public backends send replies through this host.
# On return, NAT restores the client destination before lb-nat4-in2out
# restores the backend source to the VIP. There is no fixed DNAT mapping.
# Backends see the LB address; TLS passes through unchanged.
########################################################################
vc set interface state "$WAN_IF" up
vc set interface ip address "$WAN_IF" "$HOST_IP/$HOST_PLEN"

vc nat44 plugin enable sessions 65536
vc nat44 forwarding enable
vc nat44 add address "$HOST_IP"
# Preserve the VIP source and SSH port after LB or host-stack processing.
vc nat44 add identity mapping "$HOST_IP"
vc set interface nat44 out "$WAN_IF" output-feature

vc lb conf ip4-src-address "$HOST_IP" buckets 65536 timeout 300
vc lb vip "$HOST_IP/32" protocol tcp port "$PORT" encap nat4 target_port "$PORT" new_len 1024
for i in "${!backend_addresses[@]}"; do
  vc lb as "$HOST_IP/32" protocol tcp port "$PORT" "${backend_addresses[$i]}" weight "${backend_weights[$i]}"
done
vc lb set interface nat4 in "$WAN_IF"

vc ip route add 0.0.0.0/0 via "$GW" "$WAN_IF"

########################################################################
# management punt path: VPP -> tap -> host stack (ssh et al.)
#
# The host's WAN IP must NOT be the primary address of the tap: Linux picks
# the ARP sender address with inet_select_addr(dev, dst, RT_SCOPE_LINK), which
# only walks primary addresses.  If 194.147.100.232/32 is added first it
# becomes primary, 10.30.0.2/30 becomes secondary, and the host sends
# "who-has 10.30.0.1 tell 194.147.100.232".  VPP's arp-reply treats that as an
# address conflict (IP4 source address matches local interface) and drops it,
# so the tap never resolves and the punt redirect blackholes.
# => add 10.30.0.2/30 first so it stays the primary address.
########################################################################
vc create tap id 10 if-name punttap host-if-name vpp-punt
vc set interface state punttap up
vc set interface ip address punttap 10.30.0.1/30

ip link set vpp-punt up
sysctl -qw net.ipv6.conf.vpp-punt.disable_ipv6=1
sysctl -qw net.ipv4.conf.vpp-punt.rp_filter=2

hc() {   # host-side command, never silent
  local out rc
  out=$("$@" 2>&1); rc=$?
  printf '%s | host rc=%d | %s | %s\n' "$(date -Is)" "$rc" "$*" "$out" >> "$SETUPLOG"
  [ $rc -ne 0 ] && { echo "vpp-lb: HOST FAILED [$*] rc=$rc: $out" >&2; FAILED=$((FAILED+1)); }
  return 0
}

# Punt subnet address FIRST: it must be the primary address of the tap, else
# Linux walks primary ifas in inet_select_addr() and picks 194.147.100.232,
# making the host ARP "who-has 10.30.0.1 tell 194.147.100.232" -- which VPP's
# arp-reply rejects as an address conflict and never answers.
hc ip addr add 10.30.0.2/30 dev vpp-punt
hc ip addr add "$HOST_IP/32" dev vpp-punt
hc ip route replace default via 10.30.0.1 dev vpp-punt src "$HOST_IP"

# For-us TCP hits tcp4-input first (ip4_register_protocol in tcp.c); only with
# punt_unknown4 set does tcp_input_set_error_next() send it to ip4-punt, where
# ip4-punt-redirect hands it to the tap.  Without this it answers with RST.
vc set punt tcp all
vc set punt udp all
vc ip punt redirect add rx "$WAN_IF" via 10.30.0.2 punttap

# Run vpp-lb-diag.sh separately when diagnostics are needed.
# Startup does not clear counters or arm packet traces.

########################################################################
# end-to-end gate: only arm if the datapath really works, otherwise roll back
########################################################################
gate_ok=1
for _ in $(seq 1 10); do
  if kill -0 "$VPP_PID" 2>/dev/null &&
     $VCTL show version >/dev/null 2>&1 &&
     ip route get 1.1.1.1 2>/dev/null | grep -q 'dev vpp-punt' &&
     timeout 3 bash -c '</dev/tcp/1.1.1.1/443' >/dev/null 2>&1; then
    gate_ok=0
    break
  fi
  sleep 2
done
log "outbound-via-vpp gate: $([ $gate_ok -eq 0 ] && echo OK || echo FAILED)"

if [ $gate_ok -ne 0 ] || [ "$FAILED" -gt 0 ]; then
  {
    echo "=== show interface ===";    $VCTL show interface 2>&1
    echo "=== show ip fib ===";       $VCTL show ip fib 2>&1
    echo "=== show lb vip verbose ==="; $VCTL show lb vip verbose 2>&1
    echo "=== show nat44 sessions ==="; $VCTL show nat44 sessions 2>&1
    echo "=== show errors ===";       $VCTL show errors 2>&1 | head -60
  } >> "$SETUPLOG" 2>&1
  log "bring-up gate failed (failures=$FAILED) -> rolling back eth0 to kernel"
  /usr/local/sbin/vpp-lb-stop.sh >>"$SETUPLOG" 2>&1 || true
  exit 1
fi

{
  echo "=== show version ===";      $VCTL show version 2>&1
  echo "=== show interface ===";    $VCTL show interface 2>&1
  echo "=== show ip fib ===";       $VCTL show ip fib 2>&1
  echo "=== backend pool ===";      cat "$BACKENDS"
  echo "=== show lb vip verbose ==="; $VCTL show lb vip verbose 2>&1
  echo "=== show nat44 summary ==="; $VCTL show nat44 summary 2>&1
  echo "=== show nat44 static mappings ==="; $VCTL show nat44 static mappings 2>&1
  echo "=== show nat44 sessions ==="; $VCTL show nat44 sessions 2>&1
  echo "=== show errors ===";       $VCTL show errors 2>&1 | head -40
} >> "$SETUPLOG" 2>&1

if ! kill -0 "$VPP_PID" 2>/dev/null || ! $VCTL show version >/dev/null 2>&1; then
  log "VPP exited before bring-up completed; rolling back"
  /usr/local/sbin/vpp-lb-stop.sh >>"$SETUPLOG" 2>&1 || true
  exit 1
fi
echo "$VPP_PID" > /run/vpp-lb/vpp.pid
systemctl stop "$FALLBACK_UNIT.timer" >>"$SETUPLOG" 2>&1
touch /run/vpp-lb/armed
log "vpp-lb ready (failures=$FAILED)"
echo "vpp-lb ready (failures=$FAILED)"
