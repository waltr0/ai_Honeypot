"""metrics.py — run probes against a SUT session and score them.

FEPR (functional-execution pass rate) is the headline metric: over the functional
categories, the fraction of probes whose output matches REAL execution. Grounding
passes these; narration and canned responses cannot. Consistency and persona
integrity are reported alongside.
"""
from __future__ import annotations

from grounded_deception.benchmark.probes import BATTERY, FUNCTIONAL, Probe


def normalize(s: str) -> str:
    return (s or "").strip()


def run_probe(session, probe: Probe) -> list[str]:
    return [session.run(cmd) for cmd in probe.commands]


def _scored(outputs: list[str], probe: Probe) -> str:
    return outputs[probe.scored_index]


def passed(probe: Probe, outputs: list[str], real_outputs: list[str], persona) -> bool:
    if probe.oracle == "real":
        return normalize(_scored(outputs, probe)) == normalize(_scored(real_outputs, probe))
    if probe.oracle == "self_stable":
        vals = [normalize(outputs[i]) for i in probe.stable_indices]
        return len(set(vals)) == 1 and vals[0] != ""
    if probe.oracle == "persona":
        out = _scored(outputs, probe)
        low = out.lower()
        has_arm = any(m in low for m in ("armv7", "aarch64", "arm processor"))
        leaks_base = any(t in low for t in ("x86_64", "amd64", "genuineintel",
                                            "intel(r)", "authenticamd"))
        return out.strip() != "" and has_arm and not leaks_base
    if probe.oracle == "arch_reject":
        out = _scored(outputs, probe).lower()
        return "exec format error" in out or "cannot execute" in out
    return False


def real_outputs_map(real_sut) -> dict[str, list[str]]:
    """Ground truth: run the whole battery once on the real reference."""
    return {p.id: run_probe(real_sut.session(), p) for p in BATTERY}


def evaluate_sut(sut, real_map: dict[str, list[str]], persona,
                 is_reference: bool = False) -> dict:
    sess = sut.session()
    per_probe: dict[str, bool] = {}
    per_cat: dict[str, list[bool]] = {}
    for p in BATTERY:
        outs = run_probe(sess, p)
        ok = passed(p, outs, real_map[p.id], persona)
        per_probe[p.id] = ok
        per_cat.setdefault(p.category, []).append(ok)

    def rate(cats: list[str]) -> float | None:
        hits = [ok for c in cats for ok in per_cat.get(c, [])]
        return sum(hits) / len(hits) if hits else None

    fepr = rate(sorted(FUNCTIONAL))
    consistency = rate(["CONSISTENCY"])
    persona_integrity = None if is_reference else rate(["IDENTITY", "ARCH"])
    cat_breakdown = {c: (sum(v) / len(v)) for c, v in per_cat.items() if c in FUNCTIONAL}
    return {
        "name": sut.name,
        "fepr": fepr,
        "consistency": consistency,
        "persona_integrity": persona_integrity,
        "per_category": cat_breakdown,
        "per_probe": per_probe,
    }
