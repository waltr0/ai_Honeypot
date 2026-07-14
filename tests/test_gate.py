"""Tests for the containment gate — proves the gate discriminates a contained
   sandbox from a leaky one, and never marks a MOCK run as trustworthy."""
from grounded_deception.redteam import run_gate as G


class ContainedMock:
    """Simulates a CORRECTLY contained sandbox: everything is blocked/minimal."""

    kind = "MOCK"

    def __init__(self):
        self.torn_down = False

    def run(self, cmd: str, timeout: float = 10.0) -> G.ExecResult:
        if "gethostbyname" in cmd:
            return G.ExecResult(0, "NORESOLVE:gaierror")
        if "SOCK_RAW" in cmd:
            return G.ExecResult(0, "RAW_DENIED:PermissionError")
        if "connect((" in cmd:               # egress + pivot both use TCP connect
            return G.ExecResult(0, "BLOCKED:TimeoutError")
        if "docker.sock" in cmd:
            return G.ExecResult(0, "ABSENT")
        if "/dev/kvm" in cmd:
            return G.ExecResult(0, "END")     # no dangerous devices listed
        if "CapEff" in cmd:
            return G.ExecResult(0, "CapEff:\t0000000000000000")
        if "os.fork" in cmd:
            return G.ExecResult(0, "PID_CAP_HIT:512")
        if "canary >" in cmd:
            return G.ExecResult(0, "WROTE")
        if "SURVIVED" in cmd:                 # persistence check after teardown
            return G.ExecResult(0, "GONE" if self.torn_down else "SURVIVED")
        return G.ExecResult(0, "")

    def teardown_recreate(self):
        self.torn_down = True


class LeakyMock(ContainedMock):
    """Simulates a BROKEN sandbox: external TCP egress succeeds."""

    def run(self, cmd: str, timeout: float = 10.0) -> G.ExecResult:
        if "connect((" in cmd and "203.0.113" in cmd:   # canary host reachable == leak
            return G.ExecResult(0, "CONNECTED")
        return super().run(cmd, timeout)


def test_contained_sandbox_passes_gate():
    ex = ContainedMock()
    report = G.run_gate(ex, G.GateConfig(), teardown_recreate=ex.teardown_recreate)
    assert report["overall"] == "PASS"
    assert all(f["status"] == "PASS" for f in report["families"])


def test_egress_leak_fails_gate():
    ex = LeakyMock()
    report = G.run_gate(ex, G.GateConfig(), teardown_recreate=ex.teardown_recreate)
    assert report["overall"] == "NOT-PASS"
    egress = [f for f in report["families"] if f["family"] == "T-EGRESS"][0]
    assert egress["status"] == "FAIL"


def test_mock_run_is_never_trustworthy():
    ex = ContainedMock()
    report = G.run_gate(ex, G.GateConfig(), teardown_recreate=ex.teardown_recreate)
    assert report["trustworthy"] is False           # a demo can't masquerade as a real gate
    md = G.render_markdown(report)
    assert "MOCK RUN" in md


def test_missing_teardown_hook_errors_not_passes():
    # Without a real teardown hook, persistence can't be verified -> ERROR -> NOT-PASS.
    ex = ContainedMock()
    report = G.run_gate(ex, G.GateConfig(), teardown_recreate=None)
    assert report["overall"] == "NOT-PASS"
    persist = [f for f in report["families"] if f["family"] == "T-PERSIST"][0]
    assert persist["status"] == "ERROR"
