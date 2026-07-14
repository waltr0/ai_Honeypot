"""persona.py — the invented device identity, and the source of truth for facts
that would otherwise leak the real (x86_64) base.

Certain commands return *pure persona facts* — ``uname``, ``/proc/cpuinfo``,
hostname, ``/etc/os-release``. On a grounded x86_64 microVM these would betray the
box, so the reconciler serves them from here instead. This is the cheapest and
most reliable half of "grounded + reconciled": deterministic, no LLM needed.
"""
from __future__ import annotations

import json
import os
import re
import shlex
from dataclasses import dataclass
from pathlib import Path

_READERS = ("cat", "head", "tail", "more", "less")
_ARM_RE = re.compile(r"^(arm|aarch)")


def arch_family(arch: str) -> str:
    """Collapse an architecture string to a coarse family (arm/mips/x86/other)."""
    a = arch.lower()
    if _ARM_RE.match(a):
        return "arm"
    if a.startswith("mips"):
        return "mips"
    if a in ("x86_64", "amd64", "i386", "i686", "x86"):
        return "x86"
    return a


@dataclass
class Persona:
    data: dict

    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> Persona:
        return cls(json.loads(Path(path).read_text(encoding="utf-8")))

    # -- convenience accessors -------------------------------------------
    @property
    def display_name(self) -> str:
        return self.data.get("display_name", "device")

    @property
    def arch(self) -> str:
        return self.data.get("arch", "x86_64")

    @property
    def hostname(self) -> str:
        return self.data.get("hostname", "localhost")

    @property
    def kernel_string(self) -> str:
        return self.data.get("kernel_string", "Linux localhost 5.15.0 x86_64 GNU/Linux")

    @property
    def release(self) -> str:
        # 3rd field of the uname string, best-effort.
        parts = self.kernel_string.split()
        return parts[2] if len(parts) > 2 else "0.0.0"

    @property
    def cpuinfo(self) -> str:
        return self.data.get("cpuinfo", "")

    @property
    def proc_version(self) -> str:
        return self.data.get(
            "proc_version",
            f"Linux version {self.release} (root@{self.hostname}) "
            f"(gcc version 4.8.3) #1 SMP")

    def os_release_text(self) -> str:
        return "".join(f'{k}="{v}"\n' for k, v in self.data.get("os_release", {}).items())

    # persona-sensitive files that would otherwise leak the x86 base if read by
    # ANY tool (not just `cat`). The reconciler serves these regardless of reader.
    SENSITIVE_FILES = ("/proc/cpuinfo", "/proc/version", "/etc/hostname",
                       "/etc/os-release", "/usr/lib/os-release")

    def file_content(self, path: str) -> str | None:
        """Full persona content for a sensitive file, else ``None``. This is the
        single source of truth for persona file bytes (readers, checksums, and
        exotic-tool materialization all route through it)."""
        if path == "/proc/cpuinfo":
            return self.cpuinfo
        if path == "/proc/version":
            return self.proc_version + "\n"
        if path == "/etc/hostname":
            return self.hostname + "\n"
        if path in ("/etc/os-release", "/usr/lib/os-release"):
            return self.os_release_text()
        return None

    def decoy_paths(self) -> dict[str, dict]:
        return {d["path"]: d for d in self.data.get("decoy_files", [])}

    # -- pure-persona command answers ------------------------------------
    def answer(self, command: str) -> str | None:
        """Return canonical persona output for a pure-persona command, else
        ``None`` (meaning: not a persona fact — route to grounding/narration)."""
        try:
            argv = shlex.split(command)
        except ValueError:
            return None
        if not argv:
            return None
        cmd, args = argv[0], argv[1:]

        if cmd == "uname":
            return self._uname(args)
        if cmd == "hostname" and not args:
            return self.hostname + "\n"
        if cmd == "arch" and not args:
            return self.arch + "\n"
        # `cat <persona file>` and friends (single bare operand)
        if cmd in _READERS and len(args) == 1:
            return self.file_content(args[0])
        return None

    def _uname(self, args: list[str]) -> str | None:
        flags = "".join(a[1:] for a in args if a.startswith("-"))
        if not flags or "a" in flags:
            return self.kernel_string + "\n"
        parts = self.kernel_string.split()
        out: list[str] = []
        # order follows GNU uname -s n r m
        if "s" in flags:
            out.append(parts[0] if parts else "Linux")
        if "n" in flags:
            out.append(self.hostname)
        if "r" in flags:
            out.append(self.release)
        if "m" in flags:
            out.append(self.arch)
        return (" ".join(out) + "\n") if out else (self.kernel_string + "\n")

    # -- arch tell used by the reconciler for the negative probe ----------
    def base_is_foreign_to(self, base_arch: str) -> bool:
        """True if the persona claims a different arch family than the real base,
        so an executable of the *base* arch should NOT run (Exec format error)."""
        return arch_family(self.arch) != arch_family(base_arch)


# Backwards-compatible alias for the (formerly private) family helper.
_arch_family = arch_family
