# Reconciliation Engine (Stage 3)

The engine that makes an LLM-invented IoT persona stay consistent with what the
grounded sandbox *actually* executes. This is the project's intellectual core:
prior LLM honeypots keep their fiction consistent with *itself*; this one
reconciles fiction with *real execution*.

## The router
Every attacker command is routed to one lane (`grounded_deception/reconcile/reconciler.py`):

| Lane | When | Defeats / enables |
|---|---|---|
| **PERSONA** | pure identity facts: `uname`, `/proc/cpuinfo`, `hostname`, `/etc/os-release` | hides the x86_64 base; deterministic, no LLM |
| **WORLD** | a path already narrated/generated | consistency probing (re-`cat`, re-`ls`, re-checksum return identical bytes) |
| **BAIT** | a decoy path read for the first time | dynamic generation → hash is stable *within* a session but unique *across* deployments (not a known static honeypot hash) |
| **ARCH_REJECT** | executing a binary whose arch a real persona-arch device couldn't run | the negative probe (an x86 ELF must fail on a claimed-ARM box) |
| **GROUND** | everything else | **functional-execution probes** — the command runs for real, then output is persona-filtered |
| **NARRATE** | no real substrate / policy says so | fills gaps the sandbox can't cover |

## Why each is consistent
- **Checksums match content:** `md5sum`/`sha256sum` of a virtual/bait path are
  computed over the *exact bytes served* for `cat`, so hash and content agree.
- **Re-reads are stable:** first generation is written to the **world model**
  (`grounded_deception/reconcile/world_model.py`), which persists per session and can seed across
  sessions — so reconnecting doesn't reset the fiction.
- **Arch is coherent:** ARM binaries run (via qemu-user on the x86 base) → GROUND;
  x86 binaries are rejected with a real `Exec format error` → ARCH_REJECT; and
  `uname`/`cpuinfo` report the persona arch → PERSONA.

## Generative layer
`grounded_deception/reconcile/llm.py` exposes `LLMEngine`. `MockLLM` is deterministic (seeded by
persona+session+path) and used for all tests. `LlamaCppLLM` wraps a local GGUF
model (TinyLlama etc.) behind a guarded import — install `llama-cpp-python` and
point it at a model to enable real generation. The persona is injected as a
hidden system prompt ("you ARE this device").

## Integration points (clean seams)
- **Down to Stage 2:** the reconciler takes an `Executor` — on the host that is
  `HostExecutor(Session)` driving the real Firecracker microVM; in tests/demo it
  is a mock. Same interface.
- **Up to Stage 4:** the GROUND-vs-NARRATE choice for ambiguous commands is a
  swappable `Policy`. `RuleBasedPolicy` is the default; Stage 4's detection-aware
  RL controller implements the same `decide()` and drops in unchanged.

## Try it
```bash
python -m grounded_deception.reconcile.demo_session   # simulated attacker session, shows lanes
pytest tests/test_reconciler.py                        # lane + consistency tests
pytest tests/test_reconcile_units.py                   # persona / world-model / LLM tests
```

## Identity-file handling (hardened in Stage 7)
Identity files that would leak the x86 base — `/proc/cpuinfo`, `/proc/version`,
`/etc/hostname`, `/etc/os-release` — are served as persona content regardless of
how they are read:
- `cat`/`head`/`tail`/`more`/`less` (with or without flags, honoring `-n N`) are
  served directly from the persona (PERSONA lane).
- Any other tool (`grep`/`strings`/`wc`/`od`/`awk`/`python`/…) that references a
  sensitive path is grounded against a **materialized** persona copy: the persona
  content is written to a sandbox temp file, the command is rewritten to read it,
  and the temp path is mapped back out of the output so the swap is invisible.
- A `PersonaFilter` backstop scrubs residual base tokens (`x86_64`, `amd64`,
  `GenuineIntel`, `AuthenticAMD`) from all grounded output.
- The complete, native mechanism is guest FS shaping
  (`grounded_deception/guest/persona_mounts.sh`), which bind-mounts persona files over the real ones
  at boot so every tool reads persona content in place.

Arch rejection applies only to attacker-droppable paths (`/tmp`, `./`, `/root`,
`/dev/shm`, …), never to system binaries (`/bin`, `/usr/bin`, …) — on the real
persona-arch rootfs those are native, and rejecting them would betray the box.
See `docs/QA_REPORT.md` for the adversarial findings that drove this.

## Honest status & limitations
- Command routing uses lightweight parsing (argv + known patterns); complex
  pipelines default to GROUND (real execution handles them correctly). Deep shell
  parsing for edge cases is future work.
- The x86-base persona still needs the reconciler for arch coherence (handled);
  the full ARM-userland build (`build_rootfs.sh --arch arm`) removes the need at
  a performance cost. This tradeoff is a paper finding.
- Generation quality/consistency under adversarial contradiction is exactly what
  Stage 5 measures against the fingerprinter-agent.
