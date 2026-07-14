"""session_shell.py — the honeypot session loop that ties the whole system together.

Given an executor (the sandbox) and an IO pair (read a line / write text), it
presents a persona-appropriate prompt, routes every attacker command through the
Stage-3 reconciler (persona facts / world-model consistency / dynamic bait / arch
rejection / grounded execution), and records a transcript. It is transport-
agnostic: the same loop backs the local demo (stdin/stdout) and, on the host, an
SSH front-end (each channel gets its own ``SessionShell`` + microVM-backed
executor).

SAFETY: this loop assumes the executor it is given is a CONTAINED sandbox. With
the in-container demo executor it is NOT contained and is for local demonstration
with benign input only — real deployment must use the microVM executor behind the
preflight gate (see :mod:`grounded_deception.deploy.preflight`).
"""
from __future__ import annotations

import uuid
from collections.abc import Callable

from grounded_deception.reconcile.llm import LLMEngine, MockLLM
from grounded_deception.reconcile.persona import Persona
from grounded_deception.reconcile.reconciler import Policy, Reconciler, RuleBasedPolicy
from grounded_deception.reconcile.world_model import WorldModel

_EXIT = {"exit", "logout", "quit"}


class SessionShell:
    def __init__(self, persona: Persona, executor, *, llm: LLMEngine | None = None,
                 policy: Policy | None = None, world: WorldModel | None = None,
                 user: str = "root", persist_dir: str | None = None) -> None:
        self.persona = persona
        self.executor = executor
        self.user = user
        self.session_id = uuid.uuid4().hex
        world = world or WorldModel(self.session_id, persist_dir=persist_dir)
        self.rec = Reconciler(persona, world, llm or MockLLM(),
                              policy=policy or RuleBasedPolicy(), base_arch="x86_64")
        self.command_count = 0
        self.transcript: list[dict] = []

    def banner(self) -> str:
        return f"Connected to {self.persona.display_name}.\n"

    def prompt(self) -> str:
        return f"{self.user}@{self.persona.hostname}:~# "

    def handle_line(self, line: str) -> tuple[str, bool]:
        """Return (output_text, should_exit)."""
        cmd = line.strip()
        if not cmd:
            return "", False
        if cmd in _EXIT:
            return "logout\n", True
        self.command_count += 1
        res = self.rec.handle(cmd, self.executor)
        out = res.stdout if res.stdout else ""
        if not out.strip() and res.stderr:
            out = res.stderr
        if out and not out.endswith("\n"):
            out += "\n"
        self.transcript.append({"cmd": cmd, "lane": res.lane.value, "rc": res.rc})
        return out, False

    def run(self, read_line: Callable[[], str | None], write: Callable[[str], None]) -> dict:
        """Drive the session. ``read_line`` returns None at EOF."""
        write(self.banner())
        while True:
            write(self.prompt())
            line = read_line()
            if line is None:                     # EOF / disconnect
                write("\n")
                break
            out, done = self.handle_line(line)
            if out:
                write(out)
            if done:
                break
        return {"session_id": self.session_id,
                "commands": self.command_count,
                "transcript": self.transcript}
