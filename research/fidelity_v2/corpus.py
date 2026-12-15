"""Pinned text inputs. Members are streamed, never unpacked to the filesystem."""

import csv
import hashlib
import json
import tarfile
from pathlib import Path
from urllib.request import urlopen

HERE = Path(__file__).resolve().parent
SOURCES = json.loads((HERE / "inputs.json").read_text(encoding="utf8"))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def documents(root, fetch=False):
    for group, name, prefix, suffix, url, digest in SOURCES:
        path = root / name
        if fetch and not path.exists():
            root.mkdir(exist_ok=True, parents=True)
            with urlopen(url, timeout=120) as res:
                data = res.read()
            if sha(data) != digest:
                raise ValueError(f"Unexpected archive: {name}")
            path.write_bytes(data)
        if sha(path.read_bytes()) != digest:
            raise ValueError(f"Wrong checksum: {name}")
        with tarfile.open(path, "r|*") as tar:
            for f in tar:
                if f.isfile() and f.name.startswith(prefix) and f.name.endswith(suffix):
                    raw = tar.extractfile(f).read()
                    if raw.strip():
                        yield group, f.name[len(prefix) :], raw.decode("utf8")


def save(path, rows):
    with open(path, "w", encoding="utf8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
