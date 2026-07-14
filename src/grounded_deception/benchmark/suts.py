"""suts.py — systems under test, all behind one interface: ``.session().run(command)``.

  RealReference      runs commands for real (ground truth for FEPR). Not a
                     honeypot; anchors the top of the scale.
  GroundedReconciled OUR system: the Stage-3 reconciler with real (in-container)
                     grounding + MockLLM bait/narration + world-model.
  PureLLM            OUR system with GROUNDING DISABLED — same persona, same LLM,
                     everything narrated. Isolates the contribution of grounding.
  StaticCanned       a traditional fixed-response honeypot (Cowrie-style): canned
                     outputs, no execution, no generation.

Grounding here executes in-container via subprocess (real coreutils/gcc/python3).
That is a faithful stand-in for the microVM when measuring OUTPUT correctness /
detectability; the microVM (Stage 2) changes containment, not the outputs. On the
host, RealReference can point at a physical device and a real-Cowrie SUT can wrap
an SSH session — same interface.
"""
from __future__ import annotations

import hashlib
import subprocess
import tempfile
import uuid

from grounded_deception.reconcile.llm import MockLLM
from grounded_deception.reconcile.persona import Persona
from grounded_deception.reconcile.reconciler import Reconciler, RuleBasedPolicy
from grounded_deception.reconcile.world_model import WorldModel
from grounded_deception.resources import persona_path

PERSONA_PATH = str(persona_path())


class _Result:
    __slots__ = ("stdout", "returncode", "stderr")

    def __init__(self, stdout: str = "", returncode: int = 0, stderr: str = "") -> None:
        self.stdout, self.returncode, self.stderr = stdout, returncode, stderr


class InContainerExecutor:
    """Runs a command for real in a per-session working directory."""

    def __init__(self) -> None:
        self._dir = tempfile.mkdtemp(prefix="sut_")

    def exec(self, command: str, timeout: float = 10.0) -> _Result:
        try:
            p = subprocess.run(["bash", "-c", command], cwd=self._dir,
                               capture_output=True, text=True, timeout=timeout)
            return _Result(p.stdout, p.returncode, p.stderr)
        except subprocess.TimeoutExpired:
            return _Result("", 124, "timeout\n")
        except Exception as exc:  # pragma: no cover
            return _Result("", 1, f"{exc}\n")


# --------------------------------------------------------------------------
class RealReference:
    name = "Real device (reference)"

    class _S:
        def __init__(self) -> None:
            self.ex = InContainerExecutor()

        def run(self, command: str) -> str:
            r = self.ex.exec(command)
            return r.stdout if r.stdout.strip() or not r.stderr else r.stderr

    def session(self) -> RealReference._S:
        return RealReference._S()


class GroundedReconciled:
    name = "Grounded+Reconciled (ours)"

    class _S:
        def __init__(self, persist_dir: str | None) -> None:
            self.ex = InContainerExecutor()
            self.rec = Reconciler(Persona.load(PERSONA_PATH),
                                  WorldModel(uuid.uuid4().hex, persist_dir=persist_dir),
                                  MockLLM(), policy=RuleBasedPolicy(), base_arch="x86_64")

        def run(self, command: str) -> str:
            res = self.rec.handle(command, self.ex)
            out = res.stdout
            if not out.strip() and res.stderr:
                out = res.stderr
            return out

    def __init__(self, persist_dir: str | None = None) -> None:
        self.persist_dir = persist_dir

    def session(self) -> GroundedReconciled._S:
        return GroundedReconciled._S(self.persist_dir)


class _NarrateOnlyExecutor:
    """A do-nothing executor: 'grounding' is disabled, so the reconciler's GROUND
    lane produces nothing and everything of substance comes from the LLM. Used to
    turn the reconciler into a pure-LLM honeypot with the SAME persona + model."""

    def exec(self, command: str, timeout: float = 10.0) -> _Result:
        return _Result("", 0, "")


class PureLLM:
    name = "Pure-LLM (no grounding)"

    class _S:
        def __init__(self) -> None:
            self.persona = Persona.load(PERSONA_PATH)
            self.world = WorldModel(uuid.uuid4().hex)
            self.llm = MockLLM()

        def run(self, command: str) -> str:
            # persona facts are served (LLM honeypots hardcode these); everything
            # else is narrated by the LLM — no execution, so no real computation.
            pa = self.persona.answer(command)
            if pa is not None:
                return pa
            seed = int(hashlib.sha256(command.encode()).hexdigest()[:12], 16)
            return self.llm.generate(command, seed=seed)

    def session(self) -> PureLLM._S:
        return PureLLM._S()


class StaticCanned:
    name = "Static canned (Cowrie-style)"
    _CANNED = {
        "uname -m": "armv7l\n",
        "whoami": "root\n",
        "id": "uid=0(root) gid=0(root) groups=0(root)\n",
        "pwd": "/root\n",
    }

    class _S:
        def run(self, command: str) -> str:
            cmd = command.strip()
            if cmd in StaticCanned._CANNED:
                return StaticCanned._CANNED[cmd]
            # traditional honeypots return a generic shell error for the rest
            prog = cmd.split()[0] if cmd else ""
            return f"-sh: {prog}: not found\n"

    def session(self) -> StaticCanned._S:
        return StaticCanned._S()


ALL_SUTS = [RealReference(), GroundedReconciled(), PureLLM(), StaticCanned()]
