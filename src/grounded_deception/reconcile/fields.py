"""Typed text output for trusted, local producers. Never infer a role from text."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum


class Role(Enum):
    CONTENT = "content"
    METADATA = "metadata"


@dataclass(frozen=True)
class Field:
    role: Role
    text: str

    def __post_init__(self) -> None:
        if not isinstance(self.role, Role) or not isinstance(self.text, str):
            raise TypeError("Expected a Role and a string")


@dataclass(frozen=True)
class FieldResult:
    """Immutable fields precede serialization. Each metadata field is complete.

    Only trusted producers may declare a payload. No deserialization of user
    tags is provided. Keep a file's bytes intact through strict UTF8 decoding.
    Diagnostics have the existing untyped semantics.
    """

    fields: tuple[Field, ...]
    stderr: str = ""
    returncode: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.fields, tuple) or not all(isinstance(f, Field) for f in self.fields):
            raise TypeError("Expected an immutable tuple of fields")

    @classmethod
    def document(cls, data: bytes) -> FieldResult:
        return cls((Field(Role.CONTENT, data.decode("utf8", errors="strict")),))

    @property
    def stdout(self) -> str:
        return "".join(f.text for f in self.fields)

    def render(self, rewrite: Callable[[str], str]) -> str:
        return "".join(f.text if f.role is Role.CONTENT else rewrite(f.text) for f in self.fields)
