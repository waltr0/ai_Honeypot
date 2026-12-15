"""filters.py — persona output filter for GROUNDED command output.

Most identity tells (uname, cpuinfo, hostname) are intercepted upstream by
``persona.answer()``, so real output rarely contains them. This filter is the
safety net: it rewrites residual base-arch / base-hostname tokens that leak
through other commands (compiler banners, ``file`` output, error strings) so
grounded output is consistent with the persona. Substrings in ordinary prose
can also match. Use FieldResult for a trusted source of literal document text.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from grounded_deception.reconcile.persona import Persona

# Base CPU-vendor strings that must never leak through grounded output.
_CPU_VENDORS = ("GenuineIntel", "AuthenticAMD")


class PersonaFilter:
    def __init__(self, persona: Persona, base_arch: str = "x86_64",
                 base_hostname: str = "") -> None:
        self.persona = persona
        self.base_arch = base_arch
        self.base_hostname = base_hostname
        # Precompute the arch tokens to scrub (base arch + its common alias).
        alias = "amd64" if base_arch == "x86_64" else base_arch
        self._arch_tokens = tuple(
            tok for tok in dict.fromkeys((base_arch, alias))
            if tok and tok != persona.arch
        )

    def rewrite(self, text: str) -> str:
        if not text:
            return text
        out = text
        for tok in self._arch_tokens:
            out = out.replace(tok, self.persona.arch)
        for vendor in _CPU_VENDORS:
            out = out.replace(vendor, "ARM")
        if self.base_hostname and self.base_hostname != self.persona.hostname:
            out = out.replace(self.base_hostname, self.persona.hostname)
        return out
