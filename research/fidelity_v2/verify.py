"""Check the evidence from the original archives. Only the standard library is needed."""

import csv
import json
import re
import sys
from collections import Counter
from pathlib import Path

from corpus import documents, sha


def table(path):
    with path.open(encoding="utf8", newline="") as stream:
        return list(csv.DictReader(stream))


def check(root, data):
    if not __debug__:
        raise RuntimeError("Assertions must be enabled")
    rows = table(data / "documents.csv")
    by_key = {(r["group"], r["path"]): r for r in rows}
    assert len(by_key) == len(rows)
    totals = {}
    terms = {
        b"x86_64": b"armv7l",
        b"amd64": b"armv7l",
        b"GenuineIntel": b"ARM",
        b"AuthenticAMD": b"ARM",
    }
    pattern = re.compile(b"|".join(terms))
    names = {k.decode(): v.decode() for k, v in terms.items()}
    word = re.compile(r"(?<!\w)(x86_64|amd64|GenuineIntel|AuthenticAMD)(?!\w)")
    for group, path, text in documents(root):
        r = by_key.pop((group, path))
        raw = text.encode()
        changed = pattern.sub(lambda m: terms[m.group()], raw)
        narrow = word.sub(lambda m: names[m.group()], text).encode()
        assert r["source"] == r["cowrie_hash"] == r["field_hash"] == sha(raw)
        assert r["global_hash"] == sha(changed) and r["word_hash"] == sha(narrow)
        expected = {
            "size": len(raw),
            "global_changed": int(raw != changed),
            "word_changed": int(raw != narrow),
            "field_changed": 0,
            "cowrie_changed": 0,
            "size_changed": int(len(raw) != len(changed)),
            "digest_mismatch": int(raw != changed),
            "stable": 1,
            "occurrences": len(pattern.findall(raw)),
        }
        assert all(r[k] == str(v) for k, v in expected.items()), path
        totals.setdefault(group, Counter()).update(dict(expected, n=1))
    assert not by_key and totals == json.loads((data / "summary.json").read_text(encoding="utf8"))
    assert len({r["source"] for r in rows}) == len(rows)
    assert len(rows) == 3925
    roles = table(data / "roles.csv")
    methods = {"field", "word", "copy", "global", "no_metadata", "no_content", "swapped"}
    layouts = {
        "whole",
        "embedded",
        "quoted",
        "multiline",
        "unicode",
        "combined",
        "field",
        "adjacent",
    }
    assert len(roles) == 224
    assert {(r["policy"], r["token"], r["layout"]) for r in roles} == {
        (p, t, f) for p in methods for t in names for f in layouts
    }
    for row in roles:
        method = row["policy"]
        meta = method in {"field", "word", "global", "no_content"}
        body = method in {"field", "copy", "no_metadata"} or (
            method == "word" and row["layout"] in {"unicode", "embedded", "adjacent"}
        )
        assert [int(row[k]) for k in ("metadata", "content", "both")] == [meta, body, meta and body]
    collisions = table(data / "collisions.csv")
    assert len(collisions) == 40
    assert {(r["token"], r["policy"], r["metadata_position"]) for r in collisions} == {
        (t, p, q)
        for t in names
        for p in ("copy", "global", "word", "positional", "field")
        for q in ("first", "last")
    }
    for r in collisions:
        t = r["token"]
        label = names[t]
        target = [label, t] if r["metadata_position"] == "first" else [t, label]
        shown = {
            "field": target,
            "copy": [t, t],
            "global": [label, label],
            "word": [label, label],
            "positional": [label, t],
        }[r["policy"]]
        assert r["source"] == sha((t + "\n" + t).encode())
        assert r["expected"] == sha("\n".join(target).encode())
        assert r["observed"] == sha("\n".join(shown).encode())
        assert int(r["correct"]) == int(target == shown)
    checks = table(data / "checks.csv")
    assert len(checks) == 10 and len({r["case"] for r in checks}) == 10
    assert all(r["passed"] == str(r["case"] in {"valid", "empty"}) for r in checks)
    if (data / "timings.csv").exists():
        times = table(data / "timings.csv")
        assert len(times) == 48 and all(int(r["wall_ns"]) > 0 for r in times)
        for block in range(12):
            batch = [r for r in times if int(r["block"]) == block]
            assert {r["policy"] for r in batch} == {"word", "copy", "field", "global"}
            assert {int(r["position"]) for r in batch} == set(range(4))
        peaks = table(data / "allocations.csv")
        assert len(peaks) == 4 and all(int(r["peak_bytes"]) > 0 for r in peaks)
    print(
        "Validated 3925 documents, 224 role outcomes, 40 collision outcomes and 10 evidence cases."
    )
    print("Changed files:", sum(int(r["global_changed"]) for r in rows))
    print(
        "Same count but different outputs under word rule:",
        sum(r["global_hash"] != r["word_hash"] for r in rows),
    )


if __name__ == "__main__":
    check(Path(sys.argv[1]), Path(sys.argv[2]))
