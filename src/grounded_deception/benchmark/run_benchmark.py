"""run_benchmark.py — run every SUT through the probe battery and the fingerprinter,
print the comparison, and write machine-readable results.

Run: ``python -m grounded_deception.benchmark.run_benchmark``
(or ``grounded-deception benchmark``).

STATUS: in-silico / development results. Grounding executes in-container against
real coreutils/gcc/python3; the pure-LLM baseline uses a deterministic mock in
place of a real small model. Final publication numbers require the host harness
(real Firecracker microVM, real Cowrie over SSH, a physical device, and a real
GGUF model) plugged into these same interfaces.
"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

from grounded_deception.benchmark.fingerprinter import FingerprinterAgent
from grounded_deception.benchmark.metrics import evaluate_sut, real_outputs_map
from grounded_deception.benchmark.suts import ALL_SUTS, RealReference
from grounded_deception.logging_utils import configure_logging, get_logger
from grounded_deception.reconcile.persona import Persona
from grounded_deception.resources import persona_path

log = get_logger(__name__)


def _fmt(x: float | None) -> str:
    return "  -  " if x is None else f"{x:5.2f}"


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="Run the FEPR / fingerprinting benchmark.")
    ap.add_argument("--out-dir", default="benchmark", help="directory for results.json + results.csv")
    args = ap.parse_args(argv)
    configure_logging()

    persona = Persona.load(persona_path())
    real = next(s for s in ALL_SUTS if isinstance(s, RealReference))
    real_map = real_outputs_map(real)
    fp = FingerprinterAgent(real_map, persona)

    print("=" * 78)
    print("GROUNDED DECEPTION — benchmark  (in-silico / development results)")
    print("persona: OpenWrt/BusyBox router (armv7l)")
    print("=" * 78)

    rows, fp_rows = [], []
    for sut in ALL_SUTS:
        is_ref = isinstance(sut, RealReference)
        rows.append(evaluate_sut(sut, real_map, persona, is_reference=is_ref))
        fp_rows.append(fp.assess(sut))

    # headline table
    hdr = f"{'system':<30}{'FEPR':>7}{'consist':>9}{'persona':>9}{'detected':>10}{'resist':>8}"
    print("\n" + hdr)
    print("-" * len(hdr))
    by_name = {s.name: s for s in ALL_SUTS}  # type: ignore[attr-defined]
    for m, f in zip(rows, fp_rows, strict=True):
        det = "REAL" if isinstance(by_name[m["name"]], RealReference) else \
              ("YES" if f["detected"] else "no")
        print(f"{m['name']:<30}{_fmt(m['fepr']):>7}{_fmt(m['consistency']):>9}"
              f"{_fmt(m['persona_integrity']):>9}{det:>10}{f['resistance']:>8.2f}")

    # per-category FEPR breakdown
    cats = ["ARITH", "INTERP", "CRYPTO", "BYTES", "COMPILE", "STATE"]
    print("\nFEPR by category:")
    chdr = f"{'system':<30}" + "".join(f"{c[:6]:>8}" for c in cats)
    print(chdr)
    print("-" * len(chdr))
    for m in rows:
        line = f"{m['name']:<30}"
        for c in cats:
            v = m["per_category"].get(c)
            line += f"{('-' if v is None else f'{v:.2f}'):>8}"
        print(line)

    # first tell per detected honeypot
    print("\nfingerprinter's first tell:")
    for f in fp_rows:
        if f["detected"]:
            print(f"    {f['name']:<30} caught by: {f['first_tell']}  "
                  f"({len(f['tells'])} tells / {len(fp.probes)} probes)")
        elif f["resistance"] == 1.0:
            print(f"    {f['name']:<30} not detected")

    # write machine-readable
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_json = out_dir / "results.json"
    out_json.write_text(json.dumps({"metrics": rows, "fingerprint": fp_rows}, indent=2),
                        encoding="utf-8")
    out_csv = out_dir / "results.csv"
    with open(out_csv, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["system", "FEPR", "consistency", "persona_integrity", "detected", "resistance"])
        for m, f in zip(rows, fp_rows, strict=True):
            w.writerow([m["name"], m["fepr"], m["consistency"], m["persona_integrity"],
                        f["detected"], f["resistance"]])
    log.info("saved %s and %s", out_json, out_csv)


if __name__ == "__main__":
    main()
