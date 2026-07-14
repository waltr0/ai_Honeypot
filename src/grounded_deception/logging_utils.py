"""Central logging configuration.

Two rules for a system that runs attacker code:

  * Operator/diagnostic output goes through :mod:`logging`, never bare ``print``,
    so it can be routed, filtered, silenced, and shipped off-box. (Program
    *results* — benchmark tables, the interactive shell — are still written to
    stdout; logging is for diagnostics and events, not report data.)
  * Security-critical events (fail-safe teardown, egress attempts, sink capture
    records) use the dedicated ``grounded_deception.security`` logger, so an
    operator can wire that logger to an append-only, tamper-evident, sandbox-
    unreachable collector independently of ordinary application logs.

Call :func:`configure_logging` once at process start (the CLI does this). Library
code only ever calls :func:`get_logger` / :func:`security_logger` and never
configures handlers itself.
"""
from __future__ import annotations

import logging
import os
import sys
from typing import TextIO

ROOT_LOGGER = "grounded_deception"
SECURITY_LOGGER = "grounded_deception.security"

_DEFAULT_FORMAT = "%(asctime)s %(levelname)-8s %(name)s: %(message)s"
_configured = False


def configure_logging(
    level: str | int | None = None,
    *,
    stream: TextIO | None = None,
    fmt: str = _DEFAULT_FORMAT,
    force: bool = False,
) -> None:
    """Configure the ``grounded_deception`` logger hierarchy.

    Idempotent: repeated calls are no-ops unless ``force=True``. The level
    defaults to the ``GD_LOG_LEVEL`` environment variable, then ``INFO``.
    """
    global _configured
    if _configured and not force:
        return

    resolved = level if level is not None else os.environ.get("GD_LOG_LEVEL", "INFO")
    if isinstance(resolved, str):
        resolved = getattr(logging, resolved.upper(), logging.INFO)

    handler = logging.StreamHandler(stream or sys.stderr)
    handler.setFormatter(logging.Formatter(fmt))

    root = logging.getLogger(ROOT_LOGGER)
    for existing in list(root.handlers):
        root.removeHandler(existing)
    root.addHandler(handler)
    root.setLevel(resolved)
    root.propagate = False
    _configured = True


def get_logger(name: str) -> logging.Logger:
    """Return a namespaced logger. ``name`` is usually ``__name__``."""
    if not name.startswith(ROOT_LOGGER):
        name = f"{ROOT_LOGGER}.{name}"
    return logging.getLogger(name)


def security_logger() -> logging.Logger:
    """Logger for safety-critical events; route this to your secure collector."""
    return logging.getLogger(SECURITY_LOGGER)
