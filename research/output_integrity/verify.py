"""Cross check a completed audit without importing the prototype. Python 3.10+."""
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import re
import sys
import tarfile

def digest(b):
    return hashlib.sha256(b).hexdigest()

def read_table(path):
    with path.open(encoding="utf8", newline="") as f:
        return list(csv.DictReader(f))

def main(root, folder):
    rows = read_table(root/"records.csv")
    records = {(r["group"], r["record"]):r for r in rows}
    assert len(records) == len(rows) == 1428
    counts = Counter(r["group"] for r in rows)
    assert counts == {"literal":16, "case_control":16, "Python":503, "Git":893}
    for r in rows:
        assert r["exact_repeat"] == r["stable"] == r["stored_digest_ok"] == "1"
        assert r["source_sha256"] == r["reported_sha256"]
        assert r["display_digest_ok"] == r["exact"] == str(int(r["display_sha256"] == r["source_sha256"]))
        assert r["equal_size"] == str(int(r["bytes_in"] == r["bytes_out"]))
        if r["group"] in {"literal","case_control"}:
            assert int(r["exact"]) == int(r["group"] == "case_control")
    # Recalculate expected displayed bytes from the documented replacement table.
    labels = {b"x86_64":b"armv7l", b"amd64":b"armv7l",
              b"GenuineIntel":b"ARM", b"AuthenticAMD":b"ARM"}
    for group, archive, prefix, suffix in [
            ("Python","Python-3.12.8.tar.xz","Python-3.12.8/Doc/",".rst"),
            ("Git","git-2.47.1.tar.xz","git-2.47.1/Documentation/",".txt")]:
        checked = set()
        with tarfile.open(folder/archive, "r:xz") as src:
            for entry in src.getmembers():
                if not (entry.isfile() and entry.name.startswith(prefix) and entry.name.endswith(suffix)):
                    continue
                data = src.extractfile(entry).read()
                if not data.strip():
                    continue
                key = entry.name.removeprefix(prefix)
                r = records[(group, key)]
                predicted = re.sub(rb"x86_64|amd64|GenuineIntel|AuthenticAMD",
                                   lambda m:labels[m.group()], data)
                assert (digest(data), digest(predicted)) == (r["source_sha256"],r["display_sha256"])
                assert (len(data),len(predicted)) == (int(r["bytes_in"]),int(r["bytes_out"]))
                for label in labels:
                    assert data.count(label) == int(r[label.decode()])
                checked.add(key)
        assert len(checked) == counts[group]
    cases = read_table(root/"scorer.csv")
    assert len(cases) == len({(x["probe"], x["test"]) for x in cases}) == 66
    assert len({r["probe"] for r in cases}) == 11
    by_test = Counter(r["test"] for r in cases)
    assert len(by_test) == 6 and set(by_test.values()) == {11}
    for row in cases:
        assert int(row["accepted"]) == int(row["test"] not in {"different_value","one_error"})
    totals = json.loads((root/"summary.json").read_text(encoding="utf8"))
    for group, n in counts.items():
        part = [r for r in rows if r["group"] == group]
        entry = totals[group]
        assert n == entry["n"]
        assert n - sum(int(r["exact"]) for r in part) == entry["changed"]
        assert sum(r["exact"]=="0" and r["equal_size"]=="1" for r in part) == entry["changed_same_size"]
        for field in entry.keys() - {"n","changed","changed_same_size"}:
            assert sum(int(r[field]) for r in part) == entry[field]
    assert totals["scorer_acceptances"] == Counter(r["test"] for r in cases if r["accepted"]=="1")
    print("Verified all 1396 archive records, 32 constructed records, 66 scoring cases and totals.")

if __name__ == "__main__":
    if not __debug__ or len(sys.argv)!=3:
        raise SystemExit("Run python verify.py RESULTS_DIRECTORY ARCHIVE_DIRECTORY with assertions enabled")
    main(Path(sys.argv[1]),Path(sys.argv[2]))
