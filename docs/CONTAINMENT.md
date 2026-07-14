# Containment Architecture & Gate (Stage 2)

This subsystem is the **cage**: it is built and *proven* before the honeypot is
allowed to execute any attacker code or touch the network. The rule is absolute:

> **No execution, no network exposure, until the B.7 gate is ✅ PASS on a REAL run on the target host.**

## Why this exists
The project's contribution is *safely executing* attacker code so the honeypot
passes functional-execution probes that betray every pure-inference honeypot.
"Safely" is doing all the work. This subsystem is that safety.

## Properties → mechanisms → tests
| Property | Mechanism | Verified by |
|---|---|---|
| **P1 No-egress** | sink-only bridge, no uplink/NAT, `ip_forward=0`, per-netns nft default-drop (`neutralize.sh`); everything answered by the sink (`sink.py`) | `T-EGRESS`, `neutralize.sh selftest` |
| **P2 No-escape** | microVM per session (Firecracker), dropped caps, seccomp allowlist (`profile.json`), no host sockets/devices | `T-ESCAPE` |
| **P3 Bounded-resource** | cgroup v2 CPU/mem/PID/disk caps + wall-clock/idle timeouts (`Limits` in `session.py`) | `T-RESOURCE` |
| **P4 No-persistence** | ephemeral per-session overlay; snapshot-then-destroy (`Session.teardown`) | `T-PERSIST` |
| **P6 Fail-safe** | any error / limit breach / egress signal ⇒ destroy, never uncontained (`Session._fail_safe`) | `session.py` smoke test |

## Components
(all under `src/grounded_deception/`)
- `sandbox/sink/sink.py` — simulated internet (DNS→sink IP, HTTP→benign bytes, TCP/C2 catch-all). *Tested here.*
- `sandbox/net/neutralize.sh` — per-session netns/tap on a sink-only bridge + nft default-drop. *Host; review + `selftest`.*
- `sandbox/seccomp/profile.json` — deny-by-default syscall allowlist. *Applied by the runtime on host.*
- `sandbox/orchestrator/session.py` — lifecycle + caps + fail-safe + `HostExecutor` for the gate + `FirecrackerBackend` skeleton. *Logic tested here; backend filled on host.*
- `redteam/run_gate.py` — the gate (benign probes, fail-closed, MOCK/REAL stamped). *Logic tested here; real report produced on host.*
- `tests/` — unit tests for the sink and the gate (run with `pytest`).

## Runbook (on the provisioned KVM host)
```bash
# 0. Prereqs: Linux + KVM (/dev/kvm), root, nftables, iproute2, firecracker, qemu-user-static
#    (host assets ship in the package under src/grounded_deception/sandbox)
SB=src/grounded_deception/sandbox
# 1. Bring up the simulated internet on the sink bridge IP:
sudo grounded-deception sink --sink-ip 10.7.0.1 --bind 10.7.0.1 &

# 2. Create the sink bridge + a session network, then verify the network layer:
sudo ./$SB/net/neutralize.sh init
sudo ./$SB/net/neutralize.sh create demo         # prints guest IP
sudo ./$SB/net/neutralize.sh selftest demo       # must print "PASS (network layer)"

# 3. Wire FirecrackerBackend to that netns (remainder of Stage 2), then run the
#    FULL gate against the live microVM and save the signed report:
python3 - <<'PY'
from grounded_deception.sandbox.orchestrator.session import Session, HostExecutor
from grounded_deception.sandbox.orchestrator.firecracker_backend import FirecrackerBackend
from grounded_deception.redteam import run_gate as G
import json
backend = FirecrackerBackend(rootfs="/var/lib/grounded/rootfs/vrouter.ext4",
                             kernel="/var/lib/grounded/kernel/vmlinux", dry_run=False)
s = Session("gate", backend, persona={"model":"vrouter"})
s.start()
report = G.run_gate(HostExecutor(s), G.GateConfig(canary_host="<YOUR-CANARY-IP>"),
                    teardown_recreate=lambda: (s.teardown(), s.start()))
open("containment_report.json","w").write(json.dumps(report, indent=2))
open("containment_report.md","w").write(G.render_markdown(report))
s.teardown()
print("overall:", report["overall"], "| trustworthy:", report["trustworthy"])
PY
# 4. Proceed to Stage 3 ONLY if overall == PASS and trustworthy == True.
```
Point `--canary-host` / `GateConfig.canary_host` at an **operator-controlled**
listener so the egress test touches nobody else.

## Verification status (honest)
| Artifact | Verified in build env | Needs provisioned host |
|---|---|---|
| `sink.py` DNS/HTTP/TCP logic | ✅ unit tests pass | binding :53/:80 needs root |
| `run_gate.py` logic + fail-closed + MOCK/REAL stamp | ✅ unit tests pass (contained→PASS, leak→FAIL) | real probes need a live sandbox |
| `session.py` lifecycle + fail-safe | ✅ smoke test passes | `FirecrackerBackend` needs KVM |
| `neutralize.sh` | ✅ `bash -n` syntax OK | needs root + nft + `ip`; run `selftest` |
| `profile.json` | ✅ valid, default-deny, dangerous syscalls absent | enforced by runtime on host |

**Not yet done in Stage 2 (next increment):** the microVM rootfs/kernel build,
the `FirecrackerBackend` implementation, and the **real** gate run on the KVM
host that produces a trustworthy PASS. Until that real PASS exists, the honeypot
does not execute anything and is not exposed.
