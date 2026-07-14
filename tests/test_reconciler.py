"""Tests for the reconciler router."""
import hashlib
from dataclasses import dataclass

from grounded_deception.reconcile.llm import MockLLM
from grounded_deception.reconcile.persona import Persona
from grounded_deception.reconcile.reconciler import Lane, Reconciler, RuleBasedPolicy
from grounded_deception.reconcile.world_model import WorldModel
from grounded_deception.resources import persona_path

PERSONA = str(persona_path())

X86_HDR = "7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00 02 00 3e 00"
ARM_HDR = "7f 45 4c 46 01 01 01 00 00 00 00 00 00 00 00 00 02 00 28 00"


@dataclass
class R:
    stdout: str = ""
    returncode: int = 0
    stderr: str = ""


class MockExecutor:
    """Simulates the sandbox: crafted ELF headers + a base-arch-leaking banner."""

    def exec(self, cmd: str, timeout: float = 10.0) -> R:
        if "od -An -tx1" in cmd:
            if "x86bin" in cmd:
                return R(stdout=X86_HDR + "\n")
            if "armbin" in cmd:
                return R(stdout=ARM_HDR + "\n")
            return R(stdout="")                      # not an ELF
        if cmd.startswith("ls"):
            return R(stdout="notes.txt\nfirmware.bin\n")
        if cmd == "gcc -v":
            return R(stdout="gcc version 12 (x86_64-alpine-linux-musl)\n")
        return R(stdout=f"[ran] {cmd}\n")


def _mk(policy=None):
    return Reconciler(Persona.load(PERSONA), WorldModel("t"), MockLLM(),
                      policy=policy, base_arch="x86_64")


def test_persona_lane():
    r = _mk().handle("uname -a", MockExecutor())
    assert r.lane is Lane.PERSONA and "armv7l" in r.stdout


def test_bait_generated_then_consistent():
    rec = _mk()
    ex = MockExecutor()
    first = rec.handle("cat /root/.ssh/id_rsa", ex)
    assert first.lane is Lane.BAIT and "BEGIN OPENSSH PRIVATE KEY" in first.stdout
    again = rec.handle("cat /root/.ssh/id_rsa", ex)
    assert again.lane is Lane.WORLD and again.stdout == first.stdout   # consistent re-read


def test_checksum_matches_served_bait():
    rec = _mk()
    ex = MockExecutor()
    served = rec.handle("cat /root/.ssh/id_rsa", ex).stdout
    ck = rec.handle("md5sum /root/.ssh/id_rsa", ex)
    assert ck.stdout.split()[0] == hashlib.md5(served.encode()).hexdigest()  # hash == content
    ck2 = rec.handle("md5sum /root/.ssh/id_rsa", ex)
    assert ck2.stdout == ck.stdout                                           # stable hash


def test_x86_binary_rejected_on_arm_persona():
    r = _mk().handle("/tmp/x86bin", MockExecutor())
    assert r.lane is Lane.ARCH_REJECT and r.rc == 126 and "Exec format error" in r.stderr


def test_arm_binary_runs_on_arm_persona():
    r = _mk().handle("/tmp/armbin", MockExecutor())
    assert r.lane is Lane.GROUND        # matches persona arch -> executed (via qemu-user on host)


def test_ground_output_is_persona_filtered():
    r = _mk().handle("gcc -v", MockExecutor())
    assert r.lane is Lane.GROUND
    assert "armv7l" in r.stdout and "x86_64" not in r.stdout   # base arch scrubbed


def test_real_command_grounds():
    r = _mk().handle("ls -la /tmp", MockExecutor())
    assert r.lane is Lane.GROUND and "firmware.bin" in r.stdout


def test_policy_can_route_to_narrate():
    rec = _mk(policy=RuleBasedPolicy(narrate_prefixes=("legacytool",)))
    r = rec.handle("legacytool --dump", MockExecutor())
    assert r.lane is Lane.NARRATE and r.stdout
