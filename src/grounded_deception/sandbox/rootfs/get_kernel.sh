#!/usr/bin/env bash
# get_kernel.sh — obtain an uncompressed guest kernel (vmlinux) for Firecracker.
#
# Firecracker boots an uncompressed ELF vmlinux (not a bzImage). Two options:
#   1. Download a prebuilt Firecracker CI kernel (fast; good for the persona).
#   2. Build from source with the Firecracker microVM config (reproducible;
#      recommended for the paper's artifact so reviewers can rebuild).
#
# STATUS: needs network (option 1) or a kernel toolchain (option 2). Not run in
# the build environment. Review + run on the provisioned host.
set -euo pipefail

OUT="/var/lib/grounded/kernel/vmlinux"
ARCH="$(uname -m)"    # x86_64 or aarch64
MODE="${1:-download}" # download | build
mkdir -p "$(dirname "$OUT")"

if [[ "$MODE" == "download" ]]; then
  # Firecracker publishes CI kernels; pin a known-good version in production.
  base="https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.10/${ARCH}"
  echo "[kernel] downloading prebuilt vmlinux for $ARCH"
  wget -qO "$OUT" "${base}/vmlinux-6.1.102" \
    || { echo "download failed — use: $0 build" >&2; exit 1; }
  echo "[kernel] saved $OUT"
else
  # Reproducible build. Requires: git, build-essential, bc, flex, bison, libelf-dev.
  echo "[kernel] building vmlinux from source (this takes a while)"
  ver="6.1.102"; src="/usr/src/linux-${ver}"
  [[ -d "$src" ]] || {
    wget -qO- "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-${ver}.tar.xz" \
      | tar -xJ -C /usr/src
  }
  ( cd "$src"
    # Firecracker provides a recommended microVM config; fetch and use it.
    wget -qO .config \
      "https://raw.githubusercontent.com/firecracker-microvm/firecracker/main/resources/guest_configs/microvm-kernel-ci-${ARCH}-6.1.config" \
      || make tinyconfig
    make olddefconfig
    make -j"$(nproc)" vmlinux )
  cp "$src/vmlinux" "$OUT"
  echo "[kernel] saved $OUT"
fi
