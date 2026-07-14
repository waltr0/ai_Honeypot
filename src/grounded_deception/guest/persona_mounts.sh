#!/bin/sh
# persona_mounts.sh — shape the guest so identity files are NATIVELY persona-
# consistent, closing identity leaks for every tool (grep/od/strings/python/...),
# not just the readers the reconciler intercepts.
#
# Runs once at guest boot (invoked by the in-guest agent) BEFORE any attacker
# session. It bind-mounts persona-authored files over the real ones. Because a
# Firecracker guest on an x86 host is x86, /proc/cpuinfo and /proc/version would
# otherwise reveal the base — this makes them read persona content in place.
#
# The reconciler's persona-file interception + materialization remain as an
# in-band backstop (e.g. for paths that cannot be bind-mounted, or defense in
# depth). This script is the primary, complete mechanism.
#
# Usage: persona_mounts.sh /etc/gd/persona   (a directory of persona files)
set -eu

PERSONA_DIR="${1:-/etc/gd/persona}"

bind_over() {
    src="$1"; dst="$2"
    [ -f "$src" ] || { echo "persona file missing: $src" >&2; return 0; }
    # mount --bind requires the target to exist; procfs targets already do.
    if [ -e "$dst" ]; then
        mount --bind "$src" "$dst" && echo "bound $dst <- $src"
    fi
}

# procfs identity
bind_over "$PERSONA_DIR/cpuinfo"    /proc/cpuinfo
bind_over "$PERSONA_DIR/version"    /proc/version
# system identity
bind_over "$PERSONA_DIR/hostname"   /etc/hostname
bind_over "$PERSONA_DIR/os-release" /etc/os-release
bind_over "$PERSONA_DIR/os-release" /usr/lib/os-release

# hostname the running kernel reports to `hostname`/uname -n
if [ -f "$PERSONA_DIR/hostname" ]; then
    hostname "$(cat "$PERSONA_DIR/hostname")" 2>/dev/null || true
fi

echo "persona mounts applied from $PERSONA_DIR"
