"""A file read must succeed before equality can count as a pass."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256


@dataclass(frozen=True)
class Read:
    data: bytes
    status: int


@dataclass(frozen=True)
class Evidence:
    reference_ok: bool
    reads_ok: bool
    repeatable: bool | None
    exact: bool | None
    checksum_agrees: bool | None

    @property
    def passed(self) -> bool:
        return all(
            (self.reference_ok, self.reads_ok, self.repeatable, self.exact, self.checksum_agrees)
        )


def assess(reference: Read, first: Read, second: Read, digest: str | None) -> Evidence:
    """Score an ordinary complete read. None means no usable observation."""
    valid = reference.status == 0
    success = first.status == second.status == 0
    return Evidence(
        valid,
        success,
        first.data == second.data if success else None,
        reference.data == first.data if success and valid else None,
        sha256(first.data).hexdigest() == digest if success and digest is not None else None,
    )
