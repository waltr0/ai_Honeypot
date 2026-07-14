"""Locate packaged data files (personas, seccomp profile, shell assets).

Uses :mod:`importlib.resources` so paths resolve correctly whether the package
runs from a source checkout or an installed wheel, instead of the brittle
``Path(__file__).resolve().parents[N]`` walks the pre-refactor code relied on.
"""
from __future__ import annotations

from importlib.resources import files
from pathlib import Path

_SANDBOX_PKG = "grounded_deception.sandbox"


def _resource(*parts: str) -> Path:
    trav = files(_SANDBOX_PKG)
    for part in parts:
        trav = trav.joinpath(part)
    return Path(str(trav))


def persona_path(name: str = "vrouter") -> Path:
    """Filesystem path to the bundled persona ``<name>.json``."""
    return _resource("personas", f"{name}.json")


def seccomp_profile_path() -> Path:
    """Filesystem path to the bundled seccomp allow-list profile."""
    return _resource("seccomp", "profile.json")


def neutralize_script_path() -> Path:
    """Filesystem path to the bundled network-neutralization script."""
    return _resource("net", "neutralize.sh")
