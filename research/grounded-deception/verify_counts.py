"""Verify the local result tables using only the Python standard library."""

import csv
import hashlib
from pathlib import Path

HERE = Path(__file__).resolve().parent


def rows(name: str) -> list[dict[str, str]]:
    with (HERE / name).open(encoding="utf-8", newline="") as source:
        return list(csv.DictReader(source))


def check(condition: bool) -> None:
    if not condition:
        raise ValueError("Unexpected study data. Check the tables against the source.")


for entry in (HERE / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines():
    digest, name = entry.split("  ")
    data = (HERE / name).read_bytes().replace(b"\r\n", b"\n")
    check(hashlib.sha256(data).hexdigest() == digest)

files = rows("files.csv")
roles = rows("roles.csv")
changed = [r for r in files if r["global_changed"] == "1"]
check(len(files) == 3925 and len(changed) == 68)
check(all(r["field_changed"] == r["cowrie_changed"] == "0" for r in files))
check(all(r["stable"] == "1" for r in changed))
check(sum(int(r["size_changed"]) for r in changed) == 4)
for policy, expected in (("word", 12), ("field", 32), ("global", 0)):
    group = [r for r in roles if r["policy"] == policy]
    check(len(group) == 32 and sum(int(r["both"]) for r in group) == expected)
print("3,925 files | 68 global changes | 0 field-aware changes | 32/32 mixed replies preserved both fields")
