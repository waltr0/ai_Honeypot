"""world_model.py — the consistency substrate.

Anything the honeypot *narrates* or *generates* (a bait file's contents, a fake
directory listing, an LLM-invented config) is recorded here so that a later
``cat``, re-``ls``, or ``md5sum`` returns the SAME thing. This is what defeats
contradiction/re-query fingerprinting and what keeps a generated bait file's hash
stable *within* a session while still being unique *across* deployments (so it
isn't a known static-honeypot hash).

The world model is consulted before grounding for known virtual paths and updated
after grounding when a command has observable side effects the fiction must
remember. It persists per session (and can be seeded cross-session).

Persistence is atomic (write-temp-then-``os.replace``) so a crash mid-write cannot
leave a truncated session file, and access is guarded by a lock so a threaded
front-end (one channel per SSH session) is safe.
"""
from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from grounded_deception.logging_utils import get_logger

log = get_logger(__name__)


@dataclass
class Entry:
    content: str
    kind: str = "file"          # file | dir | bait
    mtime: float = field(default_factory=time.time)


class WorldModel:
    def __init__(self, session_id: str, persist_dir: str | os.PathLike[str] | None = None) -> None:
        self.session_id = session_id
        self._persist = Path(persist_dir) / f"{session_id}.json" if persist_dir else None
        self._entries: dict[str, Entry] = {}
        self._lock = threading.RLock()
        if self._persist and self._persist.exists():
            try:
                self.load()
            except Exception as exc:
                # A corrupted/partial/tampered session file must not crash the
                # session — start fresh (fail-safe).
                log.warning("world model %s unreadable (%s); starting fresh", self._persist, exc)
                self._entries = {}

    # -- core ops ---------------------------------------------------------
    def exists(self, path: str) -> bool:
        with self._lock:
            return path in self._entries

    def read(self, path: str) -> str | None:
        with self._lock:
            e = self._entries.get(path)
            return e.content if e else None

    def write(self, path: str, content: str, kind: str = "file") -> None:
        with self._lock:
            self._entries[path] = Entry(content=content, kind=kind)
            self._autosave()

    def kind(self, path: str) -> str | None:
        with self._lock:
            e = self._entries.get(path)
            return e.kind if e else None

    def note_dir_entry(self, directory: str, name: str) -> None:
        """Record that ``name`` appears in ``directory`` so re-listings are stable."""
        with self._lock:
            cur = self._entries.get(directory)
            names = set(cur.content.split("\n")) if cur and cur.content else set()
            names.discard("")
            names.add(name)
            self._entries[directory] = Entry(content="\n".join(sorted(names)), kind="dir")
            self._autosave()

    def list_dir(self, directory: str) -> list[str] | None:
        with self._lock:
            e = self._entries.get(directory)
            if e and e.kind == "dir":
                return [n for n in e.content.split("\n") if n]
            return None

    # -- persistence ------------------------------------------------------
    def _autosave(self) -> None:
        if self._persist:
            self.save()

    def save(self) -> None:
        if not self._persist:
            return
        with self._lock:
            self._persist.parent.mkdir(parents=True, exist_ok=True)
            blob = {p: {"content": e.content, "kind": e.kind, "mtime": e.mtime}
                    for p, e in self._entries.items()}
            payload = json.dumps(blob)
        # Atomic replace: write a sibling temp file, fsync, then rename over the
        # target so readers never observe a partial write.
        fd, tmp = tempfile.mkstemp(dir=str(self._persist.parent), suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self._persist)
        except BaseException:
            try:
                os.remove(tmp)
            except OSError:
                pass
            raise

    def load(self) -> None:
        assert self._persist is not None
        blob = json.loads(self._persist.read_text(encoding="utf-8"))
        with self._lock:
            self._entries = {
                p: Entry(content=v["content"], kind=v.get("kind", "file"),
                         mtime=v.get("mtime", time.time()))
                for p, v in blob.items()
            }
