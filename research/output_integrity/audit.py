"""Offline measurement of output integrity in Grounded Deception. Python 3.10+."""
import argparse
import csv
import hashlib
import json
import sys
import tarfile
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "src"))
from grounded_deception.benchmark.metrics import passed
from grounded_deception.benchmark.probes import BATTERY, functional_probes
from grounded_deception.reconcile.llm import MockLLM
from grounded_deception.reconcile.persona import Persona
from grounded_deception.reconcile.reconciler import Reconciler, Lane, RuleBasedPolicy
from grounded_deception.reconcile.world_model import WorldModel
from grounded_deception.resources import persona_path

ARCHIVES = [
    ("Python-3.12.8.tar.xz", "c909157bb25ec114e5869124cc2a9c4a4d4c1e957ca4ff553f1edc692101154e",
     "Python-3.12.8/Doc/", ".rst", "Python"),
    ("git-2.47.1.tar.xz", "f3d8f9bb23ae392374e91cd9d395970dabc5b9c5ee72f39884613cd84a6ed310",
     "git-2.47.1/Documentation/", ".txt", "Git"),
]
TOKENS = ("x86_64", "amd64", "GenuineIntel", "AuthenticAMD")
TEMPLATES = {"plain": "{}\n", "embedded": "prefix{}suffix\n",
             "field": '{{"label":"{}"}}\n', "lines": "begin\n{}\nend\n"}
READ = "cat record.txt"
DIGEST = "sha256sum record.txt"
PERSONA = Persona.load(str(persona_path()))
STABLE = next(p for p in BATTERY if p.id == "consist_bait")

def sha(data):
    return hashlib.sha256(data).hexdigest()

class MemoryFile:
    """Two fixed labels map to pure operations on supplied bytes. No shell or network."""
    def __init__(self, data):
        self.data = data

    def exec(self, cmd, timeout=10.0):
        if cmd == READ:
            value = self.data.decode("utf8")
        elif cmd == DIGEST:
            value = sha(self.data) + "  record.txt\n"
        else:
            raise ValueError("Unexpected operation")
        return SimpleNamespace(stdout=value, stderr="", returncode=0)

def evaluate(group, name, data):
    source = MemoryFile(data)
    rec = Reconciler(PERSONA, WorldModel("study"), MockLLM(), policy=RuleBasedPolicy(),
                     base_arch="x86_64")
    first, second, checksum = [rec.handle(label, source) for label in [READ, READ, DIGEST]]
    assert all(r.lane == Lane.GROUND and r.rc == 0 and not r.stderr
               for r in (first, second, checksum))
    assert source.exec(READ).stdout.encode() == data
    assert source.exec(DIGEST).stdout.split()[0] == sha(data)
    shown = first.stdout.encode()
    reported = checksum.stdout.split()[0]
    text = data.decode()
    return dict(group=group, record=name, bytes_in=len(data), bytes_out=len(shown),
                source_sha256=sha(data), display_sha256=sha(shown), reported_sha256=reported,
                exact=int(shown == data), equal_size=int(len(shown) == len(data)),
                stable=int(passed(STABLE, [first.stdout, second.stdout], [], PERSONA)),
                exact_repeat=int(first.stdout == second.stdout),
                stored_digest_ok=int(reported == sha(data)),
                display_digest_ok=int(reported == sha(shown)),
                **{token:text.count(token) for token in TOKENS})

def examples():
    for idx, token in enumerate(TOKENS):
        for label, template in TEMPLATES.items():
            for group, item in (("literal", token), ("case_control", token.swapcase())):
                yield group, f"{idx+1}_{label}", template.format(item).encode()

def documents(folder):
    for filename, expected, prefix, suffix, group in ARCHIVES:
        path = folder / filename
        if sha(path.read_bytes()) != expected:
            raise ValueError(f"Wrong archive checksum: {filename}")
        # Stream members as data only. Never unpack paths to disk.
        with tarfile.open(path, "r|xz") as archive:
            for m in archive:
                if not (m.isfile() and m.name.startswith(prefix) and m.name.endswith(suffix)):
                    continue
                data = archive.extractfile(m).read()
                if not data.strip():
                    continue
                data.decode("utf8", errors="strict")
                yield group, m.name[len(prefix):], data

def score_cases():
    # Independent constructed responses. Commands are never run.
    for probe in functional_probes():
        for test, candidate, reference in [
                ("matching_value", "42\n", "42\n"), ("outer_space", " 42 \n", "42\n"),
                ("different_value", "43\n", "42\n"), ("shared_error", "error\n", "error\n"),
                ("shared_empty", "", ""), ("one_error", "error\n", "42\n")]:
            out = [""] * (len(probe.commands)-1) + [candidate]
            ref = [""] * (len(probe.commands)-1) + [reference]
            yield dict(probe=probe.id, test=test, exact=int(out == ref),
                       accepted=int(passed(probe, out, ref, PERSONA)))

def table(path, rows):
    with path.open("w", newline="", encoding="utf8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)

def summarize(rows):
    report = {}
    for group in sorted(set(r["group"] for r in rows)):
        part = [r for r in rows if r["group"] == group]
        counts = {k:sum(r[k] for r in part) for k in
                  ("exact", "equal_size", "exact_repeat", "stable", "stored_digest_ok",
                   "display_digest_ok", "bytes_in", "bytes_out", *TOKENS)}
        counts["n"] = len(part)
        counts["changed_same_size"] = sum(r["equal_size"] and not r["exact"] for r in part)
        counts["changed"] = len(part) - counts["exact"]
        report[group] = counts
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archives", type=Path, help="Directory with both original archives")
    parser.add_argument("--out", type=Path, default=Path("reproduced"))
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Enable Python assertions")
    rows = [evaluate(*x) for x in examples()]
    if args.archives:
        rows.extend(evaluate(*x) for x in documents(args.archives))
    rows.sort(key=lambda r:(r["group"], r["record"]))
    assert len({(r["group"], r["record"]) for r in rows}) == len(rows)
    scores = list(score_cases())
    result = summarize(rows)
    result["scorer_acceptances"] = dict(Counter(r["test"] for r in scores if r["accepted"]))
    output = args.out
    output.mkdir(exist_ok=True, parents=True)
    table(output/"records.csv", rows)
    table(output/"scorer.csv", scores)
    data = json.dumps(result, sort_keys=True, indent=2) + "\n"
    (output/"summary.json").write_bytes(data.encode())
    print(data)

if __name__ == "__main__":
    main()
