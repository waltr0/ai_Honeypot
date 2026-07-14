"""local_demo.py — an interactive local demo of the honeypot shell.

Run: ``python -m grounded_deception.frontend.local_demo`` (or ``grounded-deception
demo``). Then type commands (uname -a, ls, cat /root/.ssh/id_rsa, ./somebinary,
exit).

*** DEMO ONLY — NOT A DEPLOYMENT ***
This wires the session shell to an IN-CONTAINER executor (real subprocess, NO
microVM isolation) so you can see the reconciler behave without a KVM host. It is
safe only for a developer typing benign commands. Real deployment must use the
microVM executor behind the preflight gate — never expose this demo to the
network.
"""
from __future__ import annotations

import subprocess
import tempfile
from dataclasses import dataclass

from grounded_deception.frontend.session_shell import SessionShell
from grounded_deception.reconcile.persona import Persona
from grounded_deception.resources import persona_path


@dataclass
class _R:
    stdout: str = ""
    returncode: int = 0
    stderr: str = ""


class _DemoExecutor:
    """Real in-container subprocess execution in a throwaway dir. NOT contained."""

    def __init__(self) -> None:
        self._dir = tempfile.mkdtemp(prefix="demo_")

    def exec(self, command: str, timeout: float = 10.0) -> _R:
        try:
            p = subprocess.run(["bash", "-c", command], cwd=self._dir,
                               capture_output=True, text=True, timeout=timeout)
            return _R(p.stdout, p.returncode, p.stderr)
        except Exception as exc:  # pragma: no cover
            return _R("", 1, f"{exc}\n")


def main(argv: list[str] | None = None) -> None:
    persona = Persona.load(persona_path())
    shell = SessionShell(persona, _DemoExecutor())
    print("*** grounded-deception LOCAL DEMO (not contained; benign input only) ***\n")

    def read_line() -> str | None:
        try:
            return input()
        except EOFError:
            return None

    summary = shell.run(read_line, lambda s: print(s, end=""))
    print(f"\n[session ended: {summary['commands']} commands]")


if __name__ == "__main__":
    main()
