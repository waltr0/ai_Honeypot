"""Tests for packaging: safe-by-default preflight, config, session shell."""
import json
import tempfile
from pathlib import Path

from grounded_deception.deploy import preflight as pf
from grounded_deception.frontend.session_shell import SessionShell
from grounded_deception.reconcile.persona import Persona
from grounded_deception.resources import persona_path

ROOT = Path(__file__).resolve().parents[1]
PERSONA = Persona.load(persona_path())


class FakeExecutor:
    def exec(self, command, timeout=10.0):
        class R:
            stdout, returncode, stderr = "FAKE-GROUNDED-OUTPUT\n", 0, ""
        return R()


# -- config is safe by default -------------------------------------------
def test_example_config_is_sink_only():
    cfg = json.loads((ROOT / "config.example.json").read_text())
    assert cfg["network"]["mode"] == "sink-only"
    assert cfg["network"]["egress"] is False
    assert cfg["listener"]["bind"] == "127.0.0.1"     # not exposed by default
    assert cfg["llm"]["engine"] == "mock"             # no model required by default


# -- preflight refuses without proven containment ------------------------
def test_preflight_refuses_without_kvm():
    ok, checks = pf.preflight(str(ROOT / "config.example.json"))
    names = {n: passed for n, passed, _ in checks}
    if not Path("/dev/kvm").exists():
        assert ok is False
        assert names["/dev/kvm present & readable"] is False
        assert names["containment gate TRUSTWORTHY PASS"] is False
    assert names["config is sink-only (egress disabled)"] is True


def test_preflight_flags_egress_config():
    bad = json.loads((ROOT / "config.example.json").read_text())
    bad["network"]["egress"] = True
    bad["network"]["mode"] = "nat"
    p = Path(tempfile.mkdtemp()) / "bad.json"
    p.write_text(json.dumps(bad))
    ok, checks = pf.preflight(str(p))
    names = {n: passed for n, passed, _ in checks}
    assert names["config is sink-only (egress disabled)"] is False
    assert ok is False


# -- the integrated session shell ----------------------------------------
def _drive(shell, lines):
    it = iter(lines)
    out = []
    shell.run(lambda: next(it, None), lambda s: out.append(s))
    return "".join(out)


def test_session_shell_persona_and_routing():
    shell = SessionShell(PERSONA, FakeExecutor())
    text = _drive(shell, ["uname -m", "ps aux", "exit"])
    assert "armv7l" in text                 # persona fact served, not the x86 base
    assert "FAKE-GROUNDED-OUTPUT" in text    # non-persona command routed to executor
    assert shell.command_count == 2          # exit is not counted
    lanes = [t["lane"] for t in shell.transcript]
    assert lanes[0] == "PERSONA"
    assert "GROUND" in lanes


def test_session_shell_prompt_and_exit():
    shell = SessionShell(PERSONA, FakeExecutor())
    assert shell.prompt() == "root@router:~# "
    out, done = shell.handle_line("exit")
    assert done is True


def test_session_shell_bait_consistent_across_reads():
    shell = SessionShell(PERSONA, FakeExecutor())
    o1, _ = shell.handle_line("cat /root/.ssh/id_rsa")
    o2, _ = shell.handle_line("cat /root/.ssh/id_rsa")
    assert "BEGIN OPENSSH PRIVATE KEY" in o1 and o1 == o2   # dynamic bait, stable
