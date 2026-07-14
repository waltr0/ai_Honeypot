# QA & Containment Recheck (Stage 7)

A focused adversarial pass over the whole system before the paper. The goal was to
find *real* defects — especially anything that would let an attacker unmask the
x86 base under the ARM persona — not to rubber-stamp. Six defects were found and
fixed; each has a regression test. The containment state machine was re-reviewed.

## Method
Drove the reconciler with the **real in-container executor** (real `/proc`,
coreutils, gcc) and issued unmasking probes an LLM-agent fingerprinter would use:
identity reads through many tools, absolute-path binaries, and persistence
tampering. Reproduced each suspected leak before fixing, then added a test.

## Findings and fixes

| # | Severity | Component | Defect | Fix | Regression test |
|---|---|---|---|---|---|
| 1 | High | reconciler / persona | `head -n3 /proc/cpuinfo` (any reader **with flags**) bypassed persona interception and leaked `GenuineIntel` and the x86 CPU | Flag-aware persona-file reads honoring `head`/`tail -n N` | `test_cpuinfo_read_with_flags_no_leak`, `test_head_honors_line_count` |
| 2 | High | persona | `cat /proc/version` was never intercepted → leaked real kernel `6.18.5`, build host, gcc version | Added `/proc/version` to persona sensitive files with a persona-consistent build string | `test_proc_version_served_from_persona` |
| 3 | High | reconciler | Exotic readers (`grep`/`strings`/`wc`/`od`/`awk`) on `/proc/cpuinfo` grounded against the **real** file and leaked x86 details | Materialize persona content into a sandbox temp file and rewrite the command to read it; map the temp path back out of the output | `test_exotic_readers_no_leak`, `test_materialization_path_is_hidden` |
| 4 | Medium | reconciler | Legitimate absolute-path system binaries (`/bin/ls`, `/usr/bin/whoami`) were **falsely** rejected with `Exec format error` (they are x86 on the base) — a router where `/bin/ls` fails is obviously fake | Restrict arch-rejection to attacker-droppable paths; system dirs are native to the persona arch on the real rootfs and are not checked | `test_system_binaries_not_arch_rejected`, `test_dropped_x86_binary_still_rejected` |
| 5 | Low | filters | CPU-vendor strings could leak through grounded output of tools not otherwise intercepted | Backstop: scrub `GenuineIntel`/`AuthenticAMD` from all grounded output | `test_filter_scrubs_vendor` |
| 6 | Medium | world-model | A corrupted/partial/tampered session persistence file crashed `WorldModel` construction, killing session setup | Fail-safe load: start fresh on any load error | `test_world_model_survives_corrupt_persist` |

Defects 1–3 are genuine unmasking vectors in the **real** deployment too: a
Firecracker guest on an x86 host is x86, so `/proc/cpuinfo` and `/proc/version`
would reveal the base unless reconciled. The primary, complete fix for identity
files is guest FS shaping (below); the in-band reconciler changes are the
transport-agnostic backstop.

## Native identity fix (guest FS shaping)
`grounded_deception/guest/persona_mounts.sh` bind-mounts persona-authored `cpuinfo`, `version`,
`hostname`, and `os-release` over the real files at guest boot, so **every** tool
(grep/od/strings/python/…) reads persona content natively — not just the readers
the reconciler intercepts. The reconciler interception + materialization remain as
defense in depth. (Host/guest-side; not exercised by the in-container test rig.)

## Containment recheck
Re-reviewed `grounded_deception/sandbox/orchestrator/session.py`. The fail-safe
invariant holds: every error path (spawn, exec, egress signal, wall/idle timeout)
routes through `_fail_safe`, which destroys the microVM and sets terminal state in
a `finally`, so a session never remains in a RUNNING/uncontained state on error;
snapshot failure never blocks destroy. `grounded_deception/redteam/run_gate.py`
still refuses to emit a trustworthy report from direct execution. The
safe-by-default launch guard (`grounded_deception/deploy/preflight.py`) still
refuses without KVM + a trustworthy gate PASS.

## Residual limitations (honest)
- If `backend.destroy()` itself fails at the hypervisor level, the state machine
  fails closed (marks the session destroyed) but cannot guarantee the VM is gone;
  a host watchdog/supervisor that force-reaps orphaned jails is recommended for
  production and is out of scope for this prototype.
- In-band materialization covers files referenced by an exact sensitive path.
  Obfuscated path references (symlinks the attacker creates to `/proc/cpuinfo`,
  `/proc/self/../cpuinfo`, reads via a copied fd) are not caught in-band; guest FS
  shaping is the mechanism that closes these, which is why it is the primary fix.
- These findings were on the identity-consistency surface. The containment
  properties (P1–P6) still require the Stage-2 gate to pass on real hardware
  before any live deployment; that has not changed.

## Test suite
Grew from 61 to 70 tests (9 new QA regression tests). Full suite green; the
benchmark headline is unchanged after the fixes (ours: FEPR 1.00, consistency
1.00, persona integrity 1.00, not fingerprinted).
