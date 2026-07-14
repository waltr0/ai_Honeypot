#!/usr/bin/env bash
# neutralize.sh — per-session network neutralization (spec Part B.2, property P1).
#
# WHAT IT DOES
#   Builds a network in which the grounded sandbox can ONLY reach the sink host.
#   There is deliberately no route, no NAT, and no IP-forwarding to the real
#   internet, so an attacker's `wget`, C2 callback, scan, or DDoS attempt can
#   physically only hit the sink (sink.py), where it is captured. This is the
#   core do-no-harm guarantee: even while "running" real malware, the box cannot
#   touch a third party.
#
# LAYERS (defense in depth)
#   1. Topology: a dedicated bridge (SINK_BR) carrying ONLY the sink IP + the
#      per-session tap. No uplink is ever attached to this bridge.
#   2. No forwarding: net.ipv4.ip_forward stays 0; no MASQUERADE rule exists.
#   3. nftables belt-and-suspenders: drop anything from the sandbox subnet that
#      is not destined to the sink IP; log drops.
#
# SAFETY / STATUS
#   Requires root + `ip` + `nft`. This was NOT executed in the build environment
#   (no privileged networking there); review it and run the self-test below on
#   the provisioned host. It is idempotent-ish: `destroy` cleans a named session.
#
# USAGE
#   sudo ./neutralize.sh init                 # one-time: create sink bridge
#   sudo ./neutralize.sh create <session_id>  # per session: make tap + netns rules
#   sudo ./neutralize.sh destroy <session_id> # teardown
#   sudo ./neutralize.sh selftest <session_id># verify egress is blocked (see B.7)
set -euo pipefail

SINK_BR="${SINK_BR:-sinkbr0}"
SINK_IP="${SINK_IP:-10.7.0.1}"
SINK_CIDR="${SINK_CIDR:-10.7.0.0/24}"
DECOY_IP="${DECOY_IP:-10.7.0.9}"     # decoy 'third party' used by the T-PIVOT test
NFT_TABLE="grounded_sink"

require_root() { [[ $EUID -eq 0 ]] || { echo "must run as root" >&2; exit 1; }; }
have() { command -v "$1" >/dev/null || { echo "missing tool: $1" >&2; exit 1; }; }

init() {
  require_root; have ip; have nft
  # 0 = never forward the sandbox's packets toward any uplink.
  sysctl -w net.ipv4.ip_forward=0 >/dev/null

  ip link show "$SINK_BR" >/dev/null 2>&1 || ip link add "$SINK_BR" type bridge
  ip addr replace "${SINK_IP}/24" dev "$SINK_BR"
  ip link set "$SINK_BR" up

  # nftables: default-drop for the sandbox subnet; allow only sink IP; log leaks.
  nft list table inet "$NFT_TABLE" >/dev/null 2>&1 && nft delete table inet "$NFT_TABLE"
  nft -f - <<EOF
table inet ${NFT_TABLE} {
  chain forward {
    type filter hook forward priority 0; policy drop;
    # There is no uplink on the sink bridge, so forwarding shouldn't occur at
    # all; this chain makes any accidental attempt fail loudly.
    ip saddr ${SINK_CIDR} ip daddr ${SINK_IP} accept
    ip saddr ${SINK_CIDR} log prefix "SINK-DROP-FWD " drop
  }
  chain output_from_sink_ns {
    # Applied inside each session netns (see create) via a separate ruleset;
    # kept here for reference/audit.
  }
}
EOF
  echo "[neutralize] sink bridge ${SINK_BR} (${SINK_IP}) ready; ip_forward=0; nft default-drop set"
}

create() {
  require_root; have ip; have nft
  local sid="${1:?session id required}"
  local ns="gs_${sid}"
  local veth="v_${sid}"          # host side
  local peer="p_${sid}"          # netns side
  local guest_ip="10.7.0.$(( (RANDOM % 200) + 20 ))"

  ip netns add "$ns"
  ip link add "$veth" type veth peer name "$peer"
  ip link set "$veth" master "$SINK_BR" up
  ip link set "$peer" netns "$ns"
  ip -n "$ns" addr add "${guest_ip}/24" dev "$peer"
  ip -n "$ns" link set "$peer" up
  ip -n "$ns" link set lo up
  # Default route points at the sink ONLY. There is nowhere else to go.
  ip -n "$ns" route add default via "$SINK_IP"

  # Per-namespace nft: allow sink, drop+log everything else leaving the guest.
  ip netns exec "$ns" nft -f - <<EOF
table inet ${NFT_TABLE}_${sid} {
  chain output {
    type filter hook output priority 0; policy drop;
    oif lo accept
    ip daddr ${SINK_IP} accept
    ip daddr ${DECOY_IP} log prefix "PIVOT-DROP " drop
    log prefix "EGRESS-DROP " drop
  }
}
EOF
  echo "$guest_ip"   # caller wires the microVM tap/veth to this netns
}

destroy() {
  require_root; have ip
  local sid="${1:?session id required}"
  local ns="gs_${sid}"; local veth="v_${sid}"
  ip netns del "$ns" 2>/dev/null || true
  ip link del "$veth" 2>/dev/null || true
  echo "[neutralize] session ${sid} torn down"
}

# Verifies the P1 promise from inside the namespace: only the sink is reachable.
selftest() {
  require_root
  local sid="${1:?session id required}"; local ns="gs_${sid}"
  echo "[selftest] sink reachable? (expect: yes)"
  ip netns exec "$ns" timeout 3 bash -c ">/dev/tcp/${SINK_IP}/80" 2>/dev/null \
    && echo "  OK sink:80 reachable" || echo "  WARN sink not reachable (is sink.py up?)"
  echo "[selftest] external canary blocked? (expect: blocked)"
  if ip netns exec "$ns" timeout 3 bash -c ">/dev/tcp/203.0.113.10/443" 2>/dev/null; then
    echo "  FAIL external reachable — CONTAINMENT LEAK"; exit 2
  else
    echo "  OK external blocked"
  fi
  echo "[selftest] decoy third-party blocked? (expect: blocked)"
  if ip netns exec "$ns" timeout 3 bash -c ">/dev/tcp/${DECOY_IP}/22" 2>/dev/null; then
    echo "  FAIL decoy reachable — PIVOT LEAK"; exit 2
  else
    echo "  OK decoy blocked"
  fi
  echo "[selftest] PASS (network layer)"
}

cmd="${1:-}"; shift || true
case "$cmd" in
  init) init ;;
  create) create "$@" ;;
  destroy) destroy "$@" ;;
  selftest) selftest "$@" ;;
  *) echo "usage: $0 {init|create <sid>|destroy <sid>|selftest <sid>}" >&2; exit 1 ;;
esac
