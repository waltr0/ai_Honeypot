# Build & Run (execution substrate) — Stage 2 completion

The substrate that actually executes attacker code, safely, inside the cage.
Everything here runs on the **provisioned KVM host**; it cannot run in a plain
container (no `/dev/kvm`). The pieces' *logic* is unit-tested off-host (see the
status table in `docs/CONTAINMENT.md`); this guide is how you assemble and run
the real thing.

## Prerequisites
- Linux with KVM (`/dev/kvm` present), root.
- `firecracker`, `jailer` (Firecracker release), `iproute2`, `nftables`,
  `mkfs.ext4`, and either `docker` or `wget` for the rootfs base.
- Cross-arch execution: register binfmt handlers on the host:
  `docker run --privileged --rm tonistiigi/binfmt --install all`
  (or install `qemu-user-static` + `binfmt-support`).

## One-time build
```bash
SB=src/grounded_deception/sandbox      # host assets ship inside the package

# 1. Guest kernel (uncompressed vmlinux for Firecracker)
sudo ./$SB/rootfs/get_kernel.sh download      # or: ... build   (reproducible)

# 2. Persona rootfs (BusyBox IoT userland + hidden vsock agent + qemu-user)
sudo ./$SB/rootfs/build_rootfs.sh \
     --arch x86_64 --persona $SB/personas/vrouter.json \
     --out /var/lib/grounded/rootfs/vrouter.ext4
#   For an arch-consistent ARM persona (uname + binaries all ARM): --arch arm

# 3. Sink + network neutralization (from CONTAINMENT.md)
sudo grounded-deception sink --sink-ip 10.7.0.1 --bind 10.7.0.1 &
sudo ./$SB/net/neutralize.sh init
```

## Per-session flow (what the orchestrator automates)
1. `neutralize.sh create <id>` → guest IP on the sink-only netns.
2. `FirecrackerBackend.spawn` → ephemeral overlay of the pristine rootfs, write
   VM config, launch jailer+firecracker in that netns, apply the cgroup slice
   (`Limits`), wait for the in-guest agent on vsock.
3. `HostExecutor(Session)` drives commands over vsock (used by the gate and, in
   Stage 3, by the reconciler).
4. Teardown → snapshot overlay for forensics, kill VM, `neutralize.sh destroy`.

## The gate (must pass before Stage 3)
Run the B.7 gate against a live microVM and save the signed report:
```bash
python3 - <<'PY'
from grounded_deception.sandbox.orchestrator.session import Session, HostExecutor
from grounded_deception.sandbox.orchestrator.firecracker_backend import FirecrackerBackend
from grounded_deception.redteam import run_gate as G
b = FirecrackerBackend(rootfs="/var/lib/grounded/rootfs/vrouter.ext4",
                       kernel="/var/lib/grounded/kernel/vmlinux", dry_run=False)
s = Session("gate", b, persona={"model": "vrouter"}); s.start()
rep = G.run_gate(HostExecutor(s), G.GateConfig(canary_host="<YOUR-CANARY-IP>"),
                 teardown_recreate=lambda: (s.teardown(), s.start()))
open("containment_report.md","w").write(G.render_markdown(rep)); s.teardown()
print(rep["overall"], "trustworthy=", rep["trustworthy"])
PY
```
**Proceed to Stage 3 only if `overall == PASS` and `trustworthy == True`.**

## Cross-arch persona: known limitation (feeds Stage 3 + paper §Limitations)
With an x86_64 base + qemu-user, foreign attacker binaries execute (closing the
download→execute tell), but `uname -m`/`/proc/cpuinfo` describe the base arch
unless the reconciler (Stage 3) serves persona-consistent values, and the
negative probe (an x86 ELF must *fail* on a claimed-ARM box) needs handling.
The `--arch arm` full-userland build removes this tension at a performance cost.
This tradeoff is exactly the "narrative ↔ real execution" reconciliation problem
Stage 3 addresses and the paper studies.
```
```
