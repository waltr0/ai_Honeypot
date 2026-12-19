# Grounded Deception 2.0

Grounded Deception is a research prototype for studying how an SSH honeypot can present a consistent device identity while preserving the results of computations. It separates the source of a response from the way the response is shown.

**Research status.** This repository contains offline measurements. It does not establish safe deployment, physical device fidelity or deception of real users. Keep the prototype offline. The intended isolation design still needs independent validation.

## File integrity study

**[Preserving file contents during identity rendering in SSH honeypots](research/grounded-deception/README.md)**

[Submitted paper (PDF)](https://portfolio-theta-nine-0he6xfu0m8.vercel.app/papers/Grounded-Deception.pdf)

[Check the counts offline](research/grounded-deception) · [Study revision](https://github.com/waltr0/ai_Honeypot/tree/4e01a42232cbdc6eb2f6c40a65fc7c4ecb82e27c/research/fidelity_v2) · [Dataset DOI](https://doi.org/10.17632/7trpvbxfn5.2)

Only four of the 68 altered files changed length. The first and second reads agreed in every case, even where the displayed content differed from storage. The mixed-reply experiment tests when retaining field roles resolves that ambiguity.

## Version 2.0

The [comparative study](research/fidelity_v2/README.md) evaluates five public document collections. The original presentation rule changed 68 of 3925 files. A word boundary rule changed the same set. An explicit separation between content and metadata preserved every document in the typed fixture. An independent Cowrie file reader also preserved every document. Neither comparison evaluates deployed systems.

The new interface is opt in. Only trusted producers that can identify complete fields should use it. Existing unstructured output keeps its original behavior. The study includes label error controls, paired inputs with identical plain text, and measurements of rendering cost.

## Why

A convincing reply can be wrong in a way that survives every repeat request. For instance, a document may refer to a processor name as part of a quotation. A device identity filter can change that text even when the underlying file is correct. The [review by Bridges and colleagues](https://doi.org/10.1109/EUROSP68448.2026.00063) motivates separating functional evidence from the plausibility of a generated response.

## Earlier measurements

The original [Mendeley Data archive](https://doi.org/10.17632/7trpvbxfn5.1) preserves the version 1 observations.

The [output integrity study](research/output_integrity/README.md) includes scripts, individual observations and a separate verifier. The adapter supplies known bytes without executing shell commands. The original reconciler processes both the text and its checksum.

| Inputs | Records | Repeatable replies | Unchanged replies | Changed at equal length |
|---|---:|---:|---:|---:|
| Python documentation | 503 | 503 | 497 | 4 |
| Git documentation | 893 | 893 | 893 | 0 |
| Constructed literals | 16 | 16 | 0 | 4 |
| Paired controls | 16 | 16 | 16 | 0 |

The six changed documents all returned a digest for the original file. Repeating the read never exposed the discrepancy. These counts describe the selected corpora only.

The [earlier development benchmark](docs/BENCHMARK_RESULTS.md) reports agreement on 11 fixed tasks. Its reference uses the same local execution class as the prototype. The comparison systems are a deterministic mock and a small response table. The benchmark did not test a physical router, Cowrie, a live model or a deployed service.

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

Follow the [offline reproduction instructions](research/output_integrity/README.md) for the output integrity experiment. That study uses only standard Python and two pinned public documentation archives.

## Limitations

The historical task results only measure the agreement of selected text. The local process backend does not provide the isolation of a separate guest. Complex shell state and the effect of different execution environments remain open questions. The optional policy simulator uses assumed costs and detection probabilities. The integrity experiment uses the default rules and makes no inference about that simulator.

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

Apache-2.0. See [`LICENSE`](LICENSE).
