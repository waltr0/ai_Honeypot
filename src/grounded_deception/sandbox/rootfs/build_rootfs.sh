#!/usr/bin/env bash
# build_rootfs.sh — build the guest rootfs for a grounded-sandbox persona.
#
# Produces an ext4 image with:
#   * a BusyBox userland (authentic IoT/router feel; the attacker's shell)
#   * python3 + the in-guest agent (guest/agent.py) on vsock (control plane;
#     hidden from the attacker)
#   * qemu-user-static + binfmt registration so foreign-arch (ARM/MIPS) attacker
#     binaries actually execute -> closes the download->execute fingerprint for
#     the common case of cross-arch IoT malware
#   * persona files (hostname, banners, /etc/os-release, motd) from a persona JSON
#
# CROSS-ARCH PERSONA (design note, feeds Stage 3 + the paper's limitations):
#   Two modes:
#   (a) x86_64/aarch64 base + qemu-user for foreign binaries (fast, KVM). uname
#       reports the base arch; a foreign attacker binary still runs via binfmt.
#       Tension: `uname -m` vs a claimed-ARM persona can disagree (negative
#       probe C.2#7). Use (b) when the persona must be arch-consistent.
#   (b) FULL foreign userland: build an ARM/MIPS rootfs (via alpine-<arch> or
#       qemu-debootstrap) so busybox, uname, and binaries are all that arch,
#       run under qemu-user. Consistent, slower. Selected with --arch arm.
#
# SAFETY: this only builds the *interior* of the cage. The image is only ever
# booted behind Stage-2 containment (no-egress netns, seccomp, cgroups). Do not
# run built images outside that containment.
#
# STATUS: needs root + mkfs.ext4 + (docker OR wget) + qemu-user-static. Not run
# in the build environment. Review, then run on the provisioned host.
set -euo pipefail

ARCH="x86_64"          # x86_64 | aarch64 | arm | mips
SIZE_MB=256
PERSONA="sandbox/personas/vrouter.json"
OUT="/var/lib/grounded/rootfs/vrouter.ext4"
BASE="alpine"          # alpine (busybox) base = IoT-authentic
ALPINE_VER="3.20"

usage() { echo "usage: $0 [--arch A] [--size MB] [--persona f.json] [--out img]"; exit 1; }
while [[ $# -gt 0 ]]; do case "$1" in
  --arch) ARCH="$2"; shift 2;; --size) SIZE_MB="$2"; shift 2;;
  --persona) PERSONA="$2"; shift 2;; --out) OUT="$2"; shift 2;;
  *) usage;; esac; done

[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
command -v mkfs.ext4 >/dev/null || { echo "need mkfs.ext4" >&2; exit 1; }

work="$(mktemp -d)"; root="$work/root"; mkdir -p "$root"
trap 'rm -rf "$work"' EXIT

echo "[rootfs] staging $BASE:$ALPINE_VER ($ARCH) base userland"
# Fetch a minimal busybox userland. Prefer a pinned alpine minirootfs tarball.
# (Mirror + checksum should be pinned in production; kept simple here.)
case "$ARCH" in
  x86_64) AARCH="x86_64";; aarch64) AARCH="aarch64";;
  arm) AARCH="armv7";; mips) AARCH="mips64";;
  *) echo "unsupported arch $ARCH" >&2; exit 1;;
esac
MIROOT="alpine-minirootfs-${ALPINE_VER}.0-${AARCH}.tar.gz"
wget -qO "$work/$MIROOT" \
  "https://dl-cdn.alpinelinux.org/alpine/v${ALPINE_VER}/releases/${AARCH}/${MIROOT}"
tar -xzf "$work/$MIROOT" -C "$root"

echo "[rootfs] installing agent runtime + qemu-user (chroot via qemu-static if foreign)"
cp /usr/bin/qemu-*-static "$root/usr/bin/" 2>/dev/null || true
cp sandbox/personas/_apk_add.sh "$root/tmp/" 2>/dev/null || true
# Add python3 (agent) + coreutils/tools that make functional probes pass.
chroot "$root" /bin/sh -c "apk add --no-cache python3 coreutils tar gzip file >/dev/null" || \
  echo "[rootfs] WARN: apk add needs network/qemu; complete in a networked build host"

echo "[rootfs] installing in-guest agent"
mkdir -p "$root/opt/agent"
cp guest/agent.py guest/proto.py "$root/opt/agent/"

echo "[rootfs] applying persona from $PERSONA"
python3 - "$PERSONA" "$root" <<'PY'
import json, sys, os
persona = json.load(open(sys.argv[1])); root = sys.argv[2]
open(os.path.join(root,"etc/hostname"),"w").write(persona.get("hostname","router")+"\n")
open(os.path.join(root,"etc/motd"),"w").write(persona.get("banner","")+"\n")
osr = persona.get("os_release",{})
open(os.path.join(root,"etc/os-release"),"w").write(
    "".join(f'{k}="{v}"\n' for k,v in osr.items()))
# /proc/cpuinfo can't be baked (procfs) — Stage 3 serves it via the reconciler.
PY

echo "[rootfs] writing init (mounts, net note, start agent on vsock)"
cat > "$root/init.grounded" <<'INIT'
#!/bin/sh
mount -t proc proc /proc 2>/dev/null
mount -t sysfs sys /sys 2>/dev/null
hostname -F /etc/hostname 2>/dev/null
# eth0 is configured by the kernel ip= boot arg (see firecracker_backend).
# Start the hidden control-plane agent on vsock:
/usr/bin/python3 /opt/agent/agent.py --mode vsock --port 5252 &
exec /bin/sh   # attacker-facing shell (busybox)
INIT
chmod +x "$root/init.grounded"

echo "[rootfs] packing ext4 image ($SIZE_MB MB) -> $OUT"
mkdir -p "$(dirname "$OUT")"
dd if=/dev/zero of="$OUT" bs=1M count="$SIZE_MB" status=none
mkfs.ext4 -q -d "$root" "$OUT"
echo "[rootfs] done: $OUT (arch=$ARCH)"
echo "[rootfs] NOTE: register binfmt on the HOST if running foreign binaries:"
echo "         docker run --privileged --rm tonistiigi/binfmt --install all"
