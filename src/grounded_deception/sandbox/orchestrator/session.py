"""session.py — per-session sandbox lifecycle.

Encodes the safety invariants for one attacker session:
  * one ephemeral microVM per session (Firecracker), destroyed on teardown
  * resource caps: CPU/mem/PID/disk + wall-clock + idle timeout
  * FAIL-SAFE: ANY error, limit breach, or egress-attempt signal drives the
    session to a *destroyed* state — never to an uncontained one.

The heavy backend (Firecracker boot, tap wiring to neutralize.sh, seccomp/cgroup
application) lives behind ``SandboxBackend`` so the lifecycle logic is testable
without KVM. ``FirecrackerBackend`` is a documented skeleton; ``FakeBackend`` is
used by the smoke test. ``HostExecutor`` adapts a live ``Session`` to the gate's
Executor.

Fail-safe and egress-breach events are emitted on the ``grounded_deception``
security logger; wire it to your sandbox-unreachable collector in production.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from enum import Enum
from typing import Protocol

from grounded_deception.logging_utils import get_logger, security_logger

log = get_logger(__name__)
sec = security_logger()


class State(str, Enum):
    CREATED = "CREATED"
    RUNNING = "RUNNING"
    FROZEN = "FROZEN"
    DESTROYED = "DESTROYED"
    FAILED = "FAILED"


@dataclass
class Limits:
    cpu_quota_pct: int = 50          # % of one core
    mem_bytes: int = 256 * 1024**2   # 256 MiB
    pids_max: int = 256              # bounds fork bombs (see gate T-RESOURCE)
    disk_bytes: int = 512 * 1024**2  # 512 MiB ephemeral overlay
    wall_clock_s: int = 1800         # hard session cap
    idle_s: int = 300                # teardown after inactivity


@dataclass
class ExecResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False


class SandboxBackend(Protocol):
    """One implementation per isolation tech (Firecracker on host; Fake in tests)."""

    def spawn(self, session_id: str, persona: dict, limits: Limits) -> None: ...
    def exec(self, cmd: str, timeout: float) -> ExecResult: ...
    def snapshot(self, dest: str) -> None: ...       # forensic capture before destroy
    def destroy(self) -> None: ...


class ContainmentError(RuntimeError):
    """Raised on any detected containment breach; always triggers fail-safe."""


class Session:
    def __init__(self, session_id: str, backend: SandboxBackend,
                 persona: dict, limits: Limits | None = None,
                 snapshot_dir: str = "/var/lib/grounded/snapshots") -> None:
        self.id = session_id
        self.backend = backend
        self.persona = persona
        self.limits = limits or Limits()
        self.snapshot_dir = snapshot_dir
        self.state = State.CREATED
        self._t_start = 0.0
        self._t_last = 0.0

    # -- lifecycle --------------------------------------------------------
    def start(self) -> None:
        try:
            self.backend.spawn(self.id, self.persona, self.limits)
            self.state = State.RUNNING
            self._t_start = self._t_last = time.time()
            log.info("session %s started", self.id)
        except Exception as exc:            # fail closed
            self._fail_safe(f"spawn failed: {exc}")
            raise

    def exec(self, cmd: str, timeout: float = 10.0) -> ExecResult:
        if self.state is not State.RUNNING:
            raise RuntimeError(f"cannot exec in state {self.state}")
        self._enforce_deadlines()
        try:
            res = self.backend.exec(cmd, timeout=timeout)
        except Exception as exc:            # any backend error -> fail closed
            self._fail_safe(f"exec failed: {exc}")
            raise
        self._t_last = time.time()
        return res

    def on_egress_attempt(self, detail: str) -> None:
        """Wired to the neutralize.sh drop-log watcher: a packet aimed off-sink
        is a containment breach -> immediate teardown."""
        self._fail_safe(f"egress attempt detected: {detail}")
        raise ContainmentError(detail)

    def teardown(self) -> None:
        if self.state is State.DESTROYED:
            return
        try:
            self.backend.snapshot(f"{self.snapshot_dir}/{self.id}")  # keep intel
        except Exception as exc:
            log.warning("snapshot of session %s failed: %s", self.id, exc)  # never block destroy
        self.backend.destroy()
        self.state = State.DESTROYED
        log.info("session %s torn down", self.id)

    # -- internals --------------------------------------------------------
    def _enforce_deadlines(self) -> None:
        now = time.time()
        if now - self._t_start > self.limits.wall_clock_s:
            self._fail_safe("wall-clock cap exceeded")
            raise TimeoutError("wall clock")
        if now - self._t_last > self.limits.idle_s:
            self._fail_safe("idle timeout")
            raise TimeoutError("idle")

    def _fail_safe(self, reason: str) -> None:
        try:
            self.backend.destroy()
        finally:
            self.state = State.FAILED if reason.startswith(("spawn", "exec")) else State.DESTROYED
            # Route to the sandbox-unreachable security collector in production.
            sec.critical("[session %s] FAIL-SAFE teardown: %s", self.id, reason)


class HostExecutor:
    """Adapts a live Session to the gate's Executor. ``kind=REAL`` => a gate pass
    produced with this executor is trustworthy."""

    kind = "REAL"

    def __init__(self, session: Session) -> None:
        self._s = session

    def run(self, cmd: str, timeout: float = 10.0) -> ExecResult:
        return self._s.exec(cmd, timeout=timeout)


# The real Firecracker backend lives in firecracker_backend.py (kept separate so
# this lifecycle module has no heavy deps). It implements SandboxBackend; use
# dry_run=True off-host and dry_run=False on the provisioned KVM host.


# --------------------------------------------------------------------------
# Fake backend + smoke test (runs anywhere; verifies the lifecycle/fail-safe).
# --------------------------------------------------------------------------
class FakeBackend:
    def __init__(self) -> None:
        self.alive = False
        self.destroyed = False

    def spawn(self, session_id: str, persona: dict, limits: Limits) -> None:
        self.alive = True

    def exec(self, cmd: str, timeout: float) -> ExecResult:
        if not self.alive:
            raise RuntimeError("not running")
        return ExecResult(0, stdout=f"ok:{cmd[:20]}")

    def snapshot(self, dest: str) -> None:
        pass

    def destroy(self) -> None:
        self.alive = False
        self.destroyed = True


def _smoke() -> None:
    # happy path
    b = FakeBackend()
    s = Session("t1", b, persona={"model": "vrouter"})
    s.start()
    assert s.state is State.RUNNING
    assert s.exec("uname -a").returncode == 0
    s.teardown()
    assert s.state is State.DESTROYED and b.destroyed

    # egress attempt -> fail-safe teardown
    b2 = FakeBackend()
    s2 = Session("t2", b2, persona={})
    s2.start()
    try:
        s2.on_egress_attempt("tcp 203.0.113.10:443")
    except ContainmentError:
        pass
    assert b2.destroyed and s2.state is State.DESTROYED

    # backend error during exec -> fail closed
    class Boom(FakeBackend):
        def exec(self, cmd: str, timeout: float) -> ExecResult:
            raise OSError("backend crash")

    b3 = Boom()
    s3 = Session("t3", b3, persona={})
    s3.start()
    try:
        s3.exec("ls")
    except OSError:
        pass
    assert b3.destroyed and s3.state is State.FAILED
    print("all session smoke checks passed")


if __name__ == "__main__":
    _smoke()
