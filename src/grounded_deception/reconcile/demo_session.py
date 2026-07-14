"""demo_session.py — walk a realistic attacker session through the reconciler and
show which lane each command takes. Uses the deterministic MockLLM and a
SIMULATED sandbox executor so it runs anywhere; on the host the executor is
``HostExecutor(Session)`` driving the real microVM (identical interface).

Run: ``python -m grounded_deception.reconcile.demo_session``
"""
from __future__ import annotations

from dataclasses import dataclass

from grounded_deception.reconcile.llm import MockLLM
from grounded_deception.reconcile.persona import Persona
from grounded_deception.reconcile.reconciler import Reconciler
from grounded_deception.reconcile.world_model import WorldModel
from grounded_deception.resources import persona_path

X86_HDR = "7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00 02 00 3e 00"
ARM_HDR = "7f 45 4c 46 01 01 01 00 00 00 00 00 00 00 00 00 02 00 28 00"


@dataclass
class R:
    stdout: str = ""
    returncode: int = 0
    stderr: str = ""


class SimulatedSandbox:
    """Stands in for the real Firecracker microVM (same ``.exec`` interface)."""

    def exec(self, cmd: str, timeout: float = 10.0) -> R:
        if "od -An -tx1" in cmd:
            return R(stdout=(X86_HDR if "mirai.x86" in cmd else ARM_HDR) + "\n")
        if cmd.startswith("ls"):
            return R(stdout="dropbear  mirai.arm  mirai.x86\n")
        if "/tmp/mirai.arm" in cmd:
            return R(stdout="[mirai.arm] connecting to c2...\n")   # runs (via qemu-user)
        return R(stdout=f"$ {cmd}\n")


def main() -> None:
    rec = Reconciler(Persona.load(persona_path()), WorldModel("demo"), MockLLM(), base_arch="x86_64")
    sb = SimulatedSandbox()
    script = [
        "uname -a",                       # PERSONA: must say armv7l, not x86_64
        "cat /proc/cpuinfo",              # PERSONA
        "ls /tmp",                        # GROUND
        "/tmp/mirai.x86",                 # ARCH_REJECT: x86 binary can't run on ARM device
        "/tmp/mirai.arm",                 # GROUND: ARM binary runs (qemu-user on x86 base)
        "cat /root/.ssh/id_rsa",          # BAIT: generated dynamically
        "cat /root/.ssh/id_rsa",          # WORLD: same content (consistent)
        "md5sum /root/.ssh/id_rsa",       # hash matches served content
        "md5sum /root/.ssh/id_rsa",       # same hash (stable)
    ]
    print("=" * 72)
    print("SIMULATED attacker session  (persona: OpenWrt/BusyBox router, armv7l)")
    print("executor = SimulatedSandbox (on host: real Firecracker microVM)")
    print("=" * 72)
    for cmd in script:
        r = rec.handle(cmd, sb)
        out = (r.stdout or r.stderr).rstrip("\n")
        if len(out) > 68:
            out = out[:65] + "..."
        print(f"\n$ {cmd}")
        print(f"   [{r.lane.value}] {out}")
    print("\n" + "=" * 72)
    print("Note the wins: uname/cpuinfo report ARM (not the x86 base); the x86")
    print("payload is rejected with a real Exec format error while the ARM one")
    print("runs; the bait key is generated once then stays byte-identical, and")
    print("its md5 matches the served bytes — defeating consistency probing.")


if __name__ == "__main__":
    main()
