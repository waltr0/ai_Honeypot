"""Offline comparative evaluation. No sessions, subprocesses, sockets or model calls."""

import argparse
import json
import platform
import random
import re
import statistics
import sys
import time
import tracemalloc
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

from corpus import HERE, documents, save, sha
from cowrie_reader import CowrieReader

sys.path.insert(0, str(HERE.parents[1] / "src"))
from grounded_deception.benchmark.integrity import Read, assess
from grounded_deception.reconcile.fields import Field, FieldResult, Role
from grounded_deception.reconcile.filters import PersonaFilter
from grounded_deception.reconcile.llm import MockLLM
from grounded_deception.reconcile.persona import Persona
from grounded_deception.reconcile.reconciler import Lane, Reconciler
from grounded_deception.reconcile.world_model import WorldModel
from grounded_deception.resources import persona_path

PERSONA = Persona.load(str(persona_path()))
REPLACE = PersonaFilter(PERSONA).rewrite
EXPECTED = {"x86_64": "armv7l", "amd64": "armv7l", "GenuineIntel": "ARM", "AuthenticAMD": "ARM"}
WORDS = re.compile(r"\b(?:x86_64|amd64|GenuineIntel|AuthenticAMD)\b")
READ = "cat record.txt"
DIGEST = "sha256sum record.txt"
POLICIES = ("global", "word", "copy", "field")


def word(text):
    return WORDS.sub(lambda m: EXPECTED[m[0]], text)


def policy(name, fields):
    if name == "field":
        return fields.render(REPLACE)
    raw = fields.stdout
    if name == "global":
        return REPLACE(raw)
    if name == "word":
        return word(raw)
    if name == "copy":
        return raw
    raise ValueError(name)


class Fixture:
    def __init__(self, raw, structured):
        self.raw = raw
        self.structured = structured

    def exec(self, cmd, timeout=10.0):
        if cmd == READ:
            if self.structured:
                return FieldResult.document(self.raw)
            value = self.raw.decode()
        elif cmd == DIGEST:
            value = sha(self.raw) + "  record.txt\n"
        else:
            raise ValueError("Only the two fixed fixture labels are supported")
        return SimpleNamespace(stdout=value, returncode=0, stderr="")


def read_pair(raw, structured):
    rec = Reconciler(PERSONA, WorldModel("fixture"), MockLLM())
    fixture = Fixture(raw, structured)
    a, b, d = (rec.handle(label, fixture) for label in (READ, READ, DIGEST))
    assert all(r.rc == 0 and r.lane == Lane.GROUND and not r.stderr for r in (a, b, d))
    first, second = Read(a.stdout.encode(), a.rc), Read(b.stdout.encode(), b.rc)
    digest = d.stdout.split()[0]
    obs = assess(Read(raw, 0), first, second, digest)
    assert obs.repeatable and digest == sha(raw)
    if structured:
        assert obs.passed
    return first.data, obs


def record(group, path, text, cowrie):
    raw = text.encode()
    old, obs = read_pair(raw, False)
    new, _ = read_pair(raw, True)
    other = cowrie.read(raw)
    assert cowrie.read(raw) == other
    words = word(text).encode()
    return {
        "group": group,
        "path": path,
        "size": len(raw),
        "source": sha(raw),
        "global_hash": sha(old),
        "word_hash": sha(words),
        "field_hash": sha(new),
        "cowrie_hash": sha(other),
        "global_changed": int(old != raw),
        "word_changed": int(words != raw),
        "field_changed": int(new != raw),
        "cowrie_changed": int(other != raw),
        "size_changed": int(len(old) != len(raw)),
        "digest_mismatch": int(not obs.checksum_agrees),
        "stable": int(obs.repeatable),
        "occurrences": sum(text.count(k) for k in EXPECTED),
    }


def dual(text, token, mask=0):
    # Only the labels change across ablations. The input strings do not.
    return FieldResult(
        (
            Field(Role.CONTENT if mask & 1 else Role.METADATA, token),
            Field(Role.CONTENT, "\n"),
            Field(Role.METADATA if mask & 2 else Role.CONTENT, text),
        )
    )


def challenges():
    for token, replacement in EXPECTED.items():
        for layout, fmt in {
            "whole": "{}",
            "embedded": "pre{}post",
            "quoted": '"{}"',
            "multiline": "first\r\n{}\nlast",
            "unicode": "α{}β",
            "combined": "{} {}",
            "field": "label={}",
            "adjacent": "{}_v2",
        }.items():
            body = fmt.format(token, token)
            for name in (*POLICIES, "no_metadata", "no_content", "swapped"):
                mask = {"no_metadata": 1, "no_content": 2, "swapped": 3}.get(name, 0)
                rendered = policy(name if not mask else "field", dual(body, token, mask))
                left, right = rendered.split("\n", 1)
                yield {
                    "token": token,
                    "layout": layout,
                    "policy": name,
                    "metadata": int(left == replacement),
                    "content": int(right == body),
                    "both": int(left == replacement and right == body),
                }


def collisions():
    """Same plain text in both orders, distinct correct outputs."""
    for token, target in EXPECTED.items():
        one = Field(Role.CONTENT, token)
        two = Field(Role.METADATA, token)
        sep = Field(Role.CONTENT, "\n")
        for order, parts, answer in [
            ("first", (two, sep, one), target + "\n" + token),
            ("last", (one, sep, two), token + "\n" + target),
        ]:
            fields = FieldResult(parts)
            assert fields.stdout == token + "\n" + token
            for name in (*POLICIES, "positional"):
                if name == "positional":
                    head, body = fields.stdout.split("\n", 1)
                    shown = REPLACE(head) + "\n" + body
                else:
                    shown = policy(name, fields)
                yield {
                    "token": token,
                    "metadata_position": order,
                    "policy": name,
                    "source": sha(fields.stdout.encode()),
                    "expected": sha(answer.encode()),
                    "observed": sha(shown.encode()),
                    "correct": int(answer == shown),
                }


def scoring():
    # Distinguish matching failures from successful empty files, and test
    # consistent corruption separately from a mismatched reported digest.
    for case, ref, a, b, d in [
        ("valid", b"value", b"value", b"value", b"value"),
        ("empty", b"", b"", b"", b""),
        ("same_error", None, None, None, None),
        ("invalid_ref", None, b"value", b"value", b"value"),
        ("error", b"value", None, None, None),
        ("unstable", b"value", b"value", b"other", b"value"),
        ("wrong_digest", b"value", b"value", b"value", b"other"),
        ("consistent_change", b"value", b"other", b"other", b"other"),
        ("no_digest", b"value", b"value", b"value", None),
        ("space", b"value", b" value ", b" value ", b" value "),
    ]:

        def read(x):
            return Read(x if x is not None else b"", int(x is None))

        evidence = assess(read(ref), read(a), read(b), None if d is None else sha(d))
        yield dict(case=case, **vars(evidence), passed=evidence.passed)


def timing(inputs, output):
    # Prepared strings, no I/O or fixture creation inside the timed loop.
    ready = [dual(text, "x86_64") for _, _, text in inputs]

    def run(name):
        return sum(len(policy(name, f)) for f in ready)

    lengths = {name: run(name) for name in POLICIES}
    rng = random.Random(20261215)
    rows = []
    for block in range(12):
        order = list(POLICIES)
        rng.shuffle(order)
        for pos, name in enumerate(order):
            cpu = time.process_time_ns()
            start = time.perf_counter_ns()
            result = run(name)
            elapsed = time.perf_counter_ns() - start
            cpu = time.process_time_ns() - cpu
            assert result == lengths[name]
            rows.append(
                {"block": block, "position": pos, "policy": name, "wall_ns": elapsed, "cpu_ns": cpu}
            )
    save(output / "timings.csv", rows)
    peak = []
    for name in POLICIES:
        tracemalloc.start()
        run(name)
        _, maximum = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        peak.append({"policy": name, "peak_bytes": maximum})
    save(output / "allocations.csv", peak)
    for name in POLICIES:
        values = [r["wall_ns"] / 1e6 for r in rows if r["policy"] == name]
        print(name, statistics.median(values), min(values), max(values))
    print(peak)
    (output / "platform.json").write_text(
        json.dumps(
            {
                "python": platform.python_version(),
                "os": platform.system(),
                "release": platform.release(),
                "machine": platform.machine(),
                "processor": platform.processor(),
                "cowrie": "3.1.12",
            },
            indent=2,
        )
        + "\n",
        encoding="utf8",
    )


def main():
    if not __debug__:
        raise RuntimeError("Run without -O")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("archives", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--fetch", action="store_true", help="Download only missing pinned archives")
    p.add_argument("--timing", action="store_true")
    args = p.parse_args()
    output = args.output
    output.mkdir(parents=True, exist_ok=True)
    docs = list(documents(args.archives, args.fetch))
    assert len({(g, k) for g, k, _ in docs}) == len(docs)
    comp = CowrieReader()
    rows = [record(g, k, s, comp) for g, k, s in docs]
    save(output / "documents.csv", rows)
    challenge = list(challenges())
    save(output / "roles.csv", challenge)
    save(output / "collisions.csv", list(collisions()))
    save(output / "checks.csv", list(scoring()))
    print(Counter(r["policy"] for r in challenge if r["both"]))
    summary = {}
    for group, _, _ in docs:
        if group in summary:
            continue
        group_rows = [r for r in rows if r["group"] == group]
        summary[group] = dict(
            n=len(group_rows),
            **{k: sum(r[k] for r in group_rows) for k in rows[0] if isinstance(rows[0][k], int)},
        )
    text = json.dumps(summary, indent=2) + "\n"
    (output / "summary.json").write_bytes(text.encode())
    print(text)
    if args.timing:
        timing(docs, output)


if __name__ == "__main__":
    main()
