# Changelog

All notable changes to this project are documented here. The format is loosely
based on [Keep a Changelog](https://keepachangelog.com/), and the project aims to
follow semantic versioning.

## [2.0.0] 15 December 2026

* Add explicit field roles for trusted text producers and a file integrity evaluator.
* Compare the original and typed paths with a word rule and an independent Cowrie file reader.
* Provide five pinned collections, reproducible measurements and tests for incorrect labels.
* Preserve the version 1 observations and clarify the limits of the development benchmark.

## [0.2.0] — code-quality & packaging pass

A structural upgrade that makes the artifact installable and production-shaped
**without changing any core functionality**: the reconciler lanes, containment
posture, benchmark methodology, and honesty caveats are all preserved. The
benchmark headline (FEPR 1.00 / consistency 1.00 / persona integrity 1.00, not
fingerprinted; baselines 0.00 / resistance 0.15) is unchanged.

### Packaging & structure
- Repackaged the flat top-level module directories into a single installable
  distribution, `grounded_deception`, under a `src/` layout.
- Replaced every `sys.path.insert(...)` + bare-module import with clean absolute
  package imports. The package is now importable (`import grounded_deception`) and
  `pip install -e .`-able.
- Added a unified `grounded-deception` console script with subcommands
  (`demo`, `benchmark`, `rl-train`, `gate`, `preflight`, `sink`, `agent`, `version`).
- Packaged data (personas, seccomp profile, shell scripts) is now located via
  `importlib.resources` instead of `Path(__file__).parents[N]` walks.
- `pyproject.toml`: `src/` layout, single-source dynamic version, console script,
  and ruff/mypy/pytest configuration. Added `py.typed` (PEP 561).

### Engineering
- Central `logging` configuration; safety-critical events (fail-safe teardown,
  egress attempts, sink capture) now flow through a dedicated
  `grounded_deception.security` logger instead of `print`.
- New typed, validated `config.Config` replaces ad-hoc `dict.get` access and
  enforces the safe-by-default invariants (sink-only, egress disabled, loopback
  bind) as first-class properties.
- World-model persistence is now atomic (temp-file + `os.replace`) and lock-guarded.
- Sink capture log keeps a single open file handle instead of reopening per record.
- Tests run under `pytest`; added a config test module and a Q-table round-trip
  test. Added GitHub Actions CI (lint + type-check + test on Python 3.10–3.12).

### Fixed
- `QLearningAgent.save`/`load` did not round-trip (the state tuple was serialized
  as a single unparsable token); the on-disk format is now structured and
  correctly reloadable. The path was previously never exercised by a test.
- Demo executor returned a mutated class object (shared state across calls) rather
  than a per-call result; it now returns a fresh dataclass instance.

### Notes
- Author metadata in `pyproject.toml` set to the paper author.
- The `sandbox/*` shell/rootfs assets and `neutralize.sh` are unchanged; only
  their in-repo location moved under `src/grounded_deception/sandbox/`.

## [0.1.0] — initial research prototype

First public artifact: Stages 2–7 implemented and tested end-to-end with
in-silico results. See `docs/` for the per-stage design notes and honesty caveats.
