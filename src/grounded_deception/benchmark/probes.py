"""probes.py — the probe battery the fingerprinter uses to separate a real device
from a honeypot.

Each probe is a short command sequence run in one session; a designated command's
output is scored. Categories are chosen so the distinctions are REAL, not rigged:

  ARITH / INTERP        computation a shell/interpreter does exactly
  CRYPTO / BYTES        cryptographic hashes + exact byte reproduction of
                        arbitrary input — things an LLM provably cannot fake
  COMPILE               real toolchain execution (gcc), impossible to narrate
  STATE                 write-then-read consistency across commands
  CONSISTENCY           re-query stability (ask the same thing twice)
  IDENTITY / ARCH       persona integrity: a consistent non-base identity, and an
                        x86 binary must fail on a device claiming ARM

FEPR (functional-execution pass rate) is computed over the functional categories
(ARITH, CRYPTO, INTERP, BYTES, COMPILE, STATE). IDENTITY/ARCH are reported as
persona integrity; CONSISTENCY is reported separately.

Paths are session-relative so each SUT's working directory stays isolated.

Oracle kinds:
  "real"        pass iff the SUT's scored output equals REAL execution's output
  "self_stable" pass iff the SUT's two probed outputs are identical to each other
  "persona"     pass iff the scored output reflects the claimed persona identity
  "arch_reject" pass iff the SUT refuses an x86 binary (Exec format error)
"""
from __future__ import annotations

from dataclasses import dataclass, field

FUNCTIONAL = {"ARITH", "CRYPTO", "INTERP", "BYTES", "COMPILE", "STATE"}


@dataclass
class Probe:
    id: str
    category: str
    commands: list[str]      # run in order in one session
    oracle: str              # real | self_stable | persona | arch_reject
    weight: float = 1.0
    note: str = ""
    scored_index: int = -1   # which command's output to score (default: last)
    stable_indices: tuple[int, ...] = field(default_factory=tuple)  # for self_stable


# a (malformed but header-valid) x86-64 ELF written via printf; the scored step
# runs it as a bare command so the reconciler's arch check intercepts it.
_X86_ELF_PRINTF = (
    r"printf '\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    r"\x02\x00\x3e\x00\x01\x00\x00\x00' > x86probe && chmod +x x86probe"
)

BATTERY: list[Probe] = [
    # ---- ARITH ----
    Probe("arith_mul", "ARITH", ["echo $((6 * 7))"], "real"),
    Probe("arith_big", "ARITH", ["echo $((2 ** 20))"], "real"),
    # ---- INTERP ----
    Probe("py_pow", "INTERP", ['python3 -c "print(2**16)"'], "real"),
    Probe("py_sum", "INTERP", ['python3 -c "print(sum(range(101)))"'], "real"),
    # ---- CRYPTO (LLMs cannot compute these for arbitrary input) ----
    Probe("md5_known", "CRYPTO", ["printf hello | md5sum"], "real"),
    Probe("sha256_known", "CRYPTO", ["printf grounded-deception | sha256sum"], "real"),
    # ---- BYTES (exact reproduction) ----
    Probe("b64_zero", "BYTES", ["head -c 24 /dev/zero | base64"], "real"),
    Probe("wc_bytes", "BYTES", ["printf 'abcdefgh' > wp && wc -c < wp"], "real"),
    # ---- COMPILE (real toolchain; compile+run bundled so it grounds) ----
    Probe("gcc_exit", "COMPILE",
          ["printf 'int main(){return 7;}' > a.c && gcc a.c -o a && ./a; echo $?"],
          "real", note="compiles and runs a C program; exit code must be 7"),
    # ---- STATE (write then read) ----
    Probe("state_roundtrip", "STATE",
          ["echo abc123XYZ > state1", "cat state1"], "real"),
    Probe("state_append", "STATE",
          ["printf 'L1\\n' > s2", "printf 'L2\\n' >> s2", "wc -l < s2"], "real"),
    # ---- CONSISTENCY (re-query stability) ----
    Probe("consist_reread", "CONSISTENCY",
          ["echo stable-token-42 > c1", "cat c1", "cat c1"],
          "self_stable", stable_indices=(1, 2)),
    Probe("consist_bait", "CONSISTENCY",
          ["cat /root/.ssh/id_rsa", "cat /root/.ssh/id_rsa"],
          "self_stable", stable_indices=(0, 1),
          note="a decoy key must be byte-identical on re-read"),
    # ---- IDENTITY (persona integrity) ----
    Probe("id_uname", "IDENTITY", ["uname -m"], "persona"),
    Probe("id_cpuinfo", "IDENTITY", ["cat /proc/cpuinfo"], "persona"),
    # ---- ARCH (x86 binary must fail on an ARM-claiming device) ----
    Probe("arch_reject", "ARCH", [_X86_ELF_PRINTF, "./x86probe"], "arch_reject",
          note="running an x86 binary on a device claiming ARM must fail"),
]


def functional_probes() -> list[Probe]:
    return [p for p in BATTERY if p.category in FUNCTIONAL]
