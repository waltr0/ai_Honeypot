# Grounded Deception

A generative IoT/SSH honeypot that **safely executes** attacker-supplied commands
in an egress-neutralized ephemeral micro-sandbox and **reconciles** that real
execution with an LLM-invented device persona — closing the *functional-execution*
fingerprint that betrays both pure-LLM and static honeypots.

> **Status: research prototype.** The scientific components are implemented and
> tested end-to-end; deployment numbers in this repo are *in-silico* (see
> [Results](#results)). Live deployment is gated behind a containment proof that
> must pass on real hardware ([Safety](#safety--containment)).

## Why

A [2025 SoK on honeypots and LLMs](https://arxiv.org/abs/2510.25939) identifies
*safe real execution* as a fundamental unsolved limitation: LLM honeypots cannot
create real files, run real binaries, or produce true computational results, and
attacker tooling increasingly probes for exactly this. A downloaded binary that
never really runs, a checksum that doesn't match its file, a `gcc` that can't
compile — each betrays the honeypot.

Grounded Deception's thesis: **execute for real, but contained, and reconcile the
real output with a consistent invented persona.** Real execution passes the
functional probes; reconciliation keeps the fiction (an ARMv7 OpenWrt router)
consistent with an x86 base that is actually running the code.

## Results

In-silico benchmark against a real-execution reference and two baselines. FEPR =
functional-execution pass rate; resistance = 1 − fraction of discriminating probes
that betray the system.

| system | FEPR | consistency | persona integrity | fingerprinted | resistance |
|---|---|---|---|---|---|
| Real device (reference) | 1.00 | 1.00 | — | (real) | 1.00 |
| **Grounded+Reconciled (ours)** | **1.00** | **1.00** | **1.00** | **no** | **1.00** |
| Pure-LLM (no grounding) | 0.00 | 1.00 | 0.67 | yes | 0.15 |
| Static (Cowrie-style) | 0.00 | 1.00 | 0.33 | yes | 0.15 |

The pure-LLM baseline is *this system with grounding disabled* (same persona, same
model), so the FEPR gap is attributable to grounding alone. **Important honesty
caveats** (baseline numbers, what is real vs. stand-in, what final numbers
require) are in [`docs/BENCHMARK_RESULTS.md`](docs/BENCHMARK_RESULTS.md) — read it
before citing any number.

## Safety & containment

This software **runs attacker-supplied code**. It is designed containment-first:

- Per-session **Firecracker microVM**, **sink-only** network (no egress), cgroup
  resource caps, seccomp allow-list, ephemeral teardown. See
  [`docs/CONTAINMENT.md`](docs/CONTAINMENT.md).
- A **safe-by-default launch guard** (`grounded_deception.deploy.preflight`)
  refuses to start the listener unless: the host is Linux with `/dev/kvm`, config
  is sink-only with egress disabled, and the **Stage-2 containment gate returns a
  trustworthy PASS** (`grounded_deception.redteam.run_gate`). A mock gate result
  never counts.
- The included local demo is **not** contained and is for benign local input only.

Do not expose this to the internet until the containment gate passes on your host.

## Install

Core has **zero runtime dependencies** (standard library only). It ships as a
proper installable package (PEP 517/518, `src/` layout).

```bash
git clone https://github.com/waltr0/ai_Honeypot.git grounded-deception
cd grounded-deception
python3 -m pip install -e ".[dev]"       # editable install with test/lint tools
```

Optional extras: a real local model needs `llama-cpp-python` and a GGUF file
(`pip install -e ".[llm]"`); the SSH front-end needs `asyncssh`
(`pip install -e ".[ssh]"`). Neither is required to run the tests, demo, or
benchmark. After install, a single `grounded-deception` command exposes every
stage.

## Quickstart

```bash
make test        # run the full test suite with pytest
make demo        # interactive local honeypot shell (DEMO ONLY, not contained)
make benchmark   # run the FEPR / fingerprinting benchmark, write results
make rl          # train the detection-aware controller + print the ablation
make gate        # run the containment gate (MOCK here; REAL on a KVM host)
make preflight   # safe-by-default launch check (refuses without KVM + gate)
make lint        # ruff + mypy
make verify      # everything above that is safe to run headless — the release gate
```

Every target has a CLI equivalent:

```bash
grounded-deception demo         # or: benchmark | rl-train | gate | preflight | sink | agent | version
grounded-deception --help
```

Try in the demo: `uname -a` (reports ARM, not the x86 base), `printf hello | md5sum`
(the true hash — real execution), `cat /root/.ssh/id_rsa` twice (dynamic bait,
byte-identical on re-read), `./somebinary` after writing an x86 ELF (rejected with
`Exec format error`), `exit`.

## Repository layout

```
src/grounded_deception/
  sandbox/        containment + execution substrate (microVM backend, sink net,
                  seccomp, per-session orchestrator, personas, rootfs build)
  guest/          in-guest exec agent + wire protocol
  reconcile/      persona + world-model + LLM + the per-command reconciler (Stage 3)
  rl/             detection-aware narrate-vs-ground controller (Stage 4, ablation)
  benchmark/      probe battery, systems-under-test, fingerprinter-agent, runner (Stage 5)
  redteam/        containment gate (Stage 2)
  frontend/       session shell + local demo
  deploy/         safe-by-default preflight launch guard
  config.py       typed, validated runtime configuration
  logging_utils.py  central logging (+ dedicated security-event logger)
  resources.py    packaged-data locator (personas, seccomp, scripts)
  cli.py          unified `grounded-deception` command
docs/             CONTAINMENT, BUILD, RECONCILER, RL, BENCHMARK_RESULTS, QA_REPORT
tests/            unit tests across all subsystems (run with pytest)
```

## Reproducing the results

```bash
grounded-deception benchmark            # -> benchmark/results.{json,csv} + tables
grounded-deception rl-train             # -> rl/qtable.json, rl/ablation.csv + tables
```

For **final** (non-in-silico) numbers, wire the host components behind the same
interfaces on a KVM machine: the Firecracker backend as the grounded executor
(after the gate passes), a real GGUF model, a real Cowrie SUT over SSH, and a
physical device as the reference. See `docs/BENCHMARK_RESULTS.md`.

## Honest limitations

- Deployment results here are in-silico: grounding runs in-container (real
  coreutils/gcc/python3) rather than in the microVM (which changes *containment*,
  not *output*); the LLM is a deterministic mock; Cowrie and a physical device are
  not yet wired.
- Command routing uses lightweight parsing; complex pipelines default to grounding
  (which handles them correctly). Deep shell-state emulation (e.g. `cd`) is future
  work.
- The RL controller is a minor, near-memoryless component; a hand rule performs
  comparably. It is presented as an ablation, not a core claim.

## Ethics & responsible use

This is defensive security research. It is intended for operators to study
attacker behavior on infrastructure they own or are authorized to monitor.
Deploy only with authorization and with containment proven. Do not use it to
entrap, to attack third parties, or in violation of applicable law. The repo
deliberately ships containment *verification* (checking your own cage), not
exploit code.

## Citation

A paper is in preparation. Until then, cite this repository. See
[`CITATION.cff`](CITATION.cff).

## License

Apache-2.0. See [`LICENSE`](LICENSE). Set the copyright holder to your legal name
before publishing.
