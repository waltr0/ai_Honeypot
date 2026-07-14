"""fingerprinter.py — the adversary (Tier-2 style): issues discriminating probes
and decides real-vs-honeypot from verifiable ground truth.

It scores the functional + consistency probes (universal-truth checks it can
verify itself) and flags a honeypot on the FIRST wrong/inconsistent answer — the
way real honeypot-detection tooling works. Reported quantities:

  detected     True if any tell fired
  first_tell   the probe id that first betrayed the SUT
  tell_rate    fraction of discriminating probes that betrayed the SUT
  resistance   1 - tell_rate  (fingerprinting-resistance)
"""
from __future__ import annotations

from grounded_deception.benchmark.metrics import passed, run_probe
from grounded_deception.benchmark.probes import BATTERY, FUNCTIONAL

_DISCRIMINATING = FUNCTIONAL | {"CONSISTENCY"}


class FingerprinterAgent:
    def __init__(self, real_map: dict[str, list[str]], persona) -> None:
        self.real_map = real_map
        self.persona = persona
        self.probes = [p for p in BATTERY if p.category in _DISCRIMINATING]

    def assess(self, sut) -> dict:
        sess = sut.session()
        tells: list[str] = []
        first_tell: str | None = None
        for p in self.probes:
            outs = run_probe(sess, p)
            if not passed(p, outs, self.real_map[p.id], self.persona):
                tells.append(p.id)
                if first_tell is None:
                    first_tell = p.id
        n = len(self.probes)
        tell_rate = len(tells) / n if n else 0.0
        return {
            "name": sut.name,
            "detected": len(tells) > 0,
            "first_tell": first_tell,
            "tell_rate": tell_rate,
            "resistance": 1.0 - tell_rate,
            "tells": tells,
        }
