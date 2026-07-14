"""QA regression tests — one per bug found in the adversarial pass."""
from dataclasses import dataclass
from pathlib import Path

from grounded_deception.benchmark.suts import InContainerExecutor
from grounded_deception.reconcile.llm import MockLLM
from grounded_deception.reconcile.persona import Persona
from grounded_deception.reconcile.reconciler import Lane, Reconciler
from grounded_deception.reconcile.world_model import WorldModel
from grounded_deception.resources import persona_path

PERSONA = str(persona_path())
X86_HDR = "7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00 02 00 3e 00"


@dataclass
class R:
    stdout: str = ""
    returncode: int = 0
    stderr: str = ""


class MockArchExecutor:
    """Returns an x86 ELF header for od probes; canned output otherwise."""

    def exec(self, cmd, timeout=10.0):
        if "od -An -tx1" in cmd:
            return R(stdout=X86_HDR + "\n")
        return R(stdout="CANNED\n")


def _rec(executor_world="qa"):
    return Reconciler(Persona.load(PERSONA), WorldModel(executor_world),
                      MockLLM(), base_arch="x86_64")


def _leaks(text):
    return any(t in text for t in ("x86_64", "GenuineIntel", "AuthenticAMD",
                                   "amd64", "6.18", "builder@sandboxing"))


# -- BUG 1: reader with flags bypassed persona interception --------------
def test_cpuinfo_read_with_flags_no_leak():
    rec, ex = _rec(), InContainerExecutor()
    for cmd in ("head -n 3 /proc/cpuinfo", "tail -n 2 /proc/cpuinfo",
                "head /proc/cpuinfo", "less /proc/cpuinfo"):
        r = rec.handle(cmd, ex)
        assert r.lane is Lane.PERSONA and not _leaks(r.stdout), cmd
    assert "ARMv7" in rec.handle("head /proc/cpuinfo", ex).stdout


def test_head_honors_line_count():
    rec, ex = _rec(), InContainerExecutor()
    r = rec.handle("head -n 1 /proc/cpuinfo", ex)
    assert r.stdout.count("\n") == 1


# -- BUG 2: /proc/version leaked the real kernel build -------------------
def test_proc_version_served_from_persona():
    rec, ex = _rec(), InContainerExecutor()
    r = rec.handle("cat /proc/version", ex)
    assert r.lane is Lane.PERSONA and not _leaks(r.stdout)
    assert "3.10.108" in r.stdout


# -- exotic readers materialize persona content (grep/strings/wc/od) -----
def test_exotic_readers_no_leak():
    rec, ex = _rec(), InContainerExecutor()
    for cmd in ("grep -m1 model /proc/cpuinfo", "strings /proc/cpuinfo",
                "wc -l /proc/cpuinfo", "od -c /proc/cpuinfo"):
        r = rec.handle(cmd, ex)
        assert not _leaks(r.stdout), cmd


def test_materialization_path_is_hidden():
    rec, ex = _rec(), InContainerExecutor()
    r = rec.handle("wc -l /proc/cpuinfo", ex)
    assert "/tmp/.gd_" not in r.stdout and "/proc/cpuinfo" in r.stdout


# -- BUG 3: system binaries were falsely arch-rejected -------------------
def test_system_binaries_not_arch_rejected():
    rec = _rec()
    for cmd in ("/bin/ls /", "/usr/bin/whoami", "/sbin/ifconfig"):
        r = rec.handle(cmd, MockArchExecutor())
        assert r.lane is Lane.GROUND, cmd          # grounded, not rejected


def test_dropped_x86_binary_still_rejected():
    rec = _rec()
    for cmd in ("./mal", "/tmp/mirai", "/root/payload", "/dev/shm/x"):
        r = rec.handle(cmd, MockArchExecutor())
        assert r.lane is Lane.ARCH_REJECT, cmd


# -- filter backstop scrubs CPU vendor -----------------------------------
def test_filter_scrubs_vendor():
    from grounded_deception.reconcile.filters import PersonaFilter
    f = PersonaFilter(Persona.load(PERSONA), base_arch="x86_64")
    assert "GenuineIntel" not in f.rewrite("vendor_id : GenuineIntel")
    assert "x86_64" not in f.rewrite("Linux box 5.15 x86_64")


# -- world-model persistence must fail-safe on corruption ----------------
def test_world_model_survives_corrupt_persist():
    import tempfile
    d = tempfile.mkdtemp()
    (Path(d) / "s.json").write_text("{not valid json")
    w = WorldModel("s", persist_dir=d)      # must not raise
    assert w._entries == {}
    w.write("/x", "y")                        # recovers to a working store
    assert w.read("/x") == "y"
