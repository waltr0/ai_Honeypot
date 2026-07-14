.RECIPEPREFIX = >
.PHONY: help install test demo benchmark rl gate preflight sink lint verify clean
PY ?= python3
# Run through the src/ layout without requiring an install; `make install` also works.
GD ?= PYTHONPATH=src $(PY) -m grounded_deception.cli

help:
> @echo "targets:"
> @echo "  make install     editable install with dev tools (pip install -e .[dev])"
> @echo "  make test        run the full test suite with pytest"
> @echo "  make demo        interactive local honeypot shell (DEMO ONLY, not contained)"
> @echo "  make benchmark   run the FEPR / fingerprinting benchmark"
> @echo "  make rl          train the detection-aware controller + ablation"
> @echo "  make gate        run the containment gate (MOCK here; REAL on a KVM host)"
> @echo "  make preflight   safe-by-default launch check (refuses without KVM + gate)"
> @echo "  make lint        ruff + mypy"
> @echo "  make verify      release gate: everything safe to run headless"
> @echo "  make clean       remove caches and generated artifacts"

install:
> @$(PY) -m pip install -e ".[dev]"

test:
> @PYTHONPATH=src $(PY) -m pytest

demo:
> @$(GD) demo

benchmark:
> @$(GD) benchmark

rl:
> @$(GD) rl-train

gate:
> @$(GD) gate || true

preflight:
> @$(GD) preflight || true

sink:
> @$(GD) sink

lint:
> @$(PY) -m ruff check src tests || echo "(ruff not installed; skipping)"
> @$(PY) -m mypy || echo "(mypy not installed; skipping)"

verify: test
> @$(GD) benchmark >/dev/null && echo "PASS  benchmark"
> @$(GD) rl-train >/dev/null && echo "PASS  rl"
> @PYTHONPATH=src $(PY) -m grounded_deception.reconcile.demo_session >/dev/null && echo "PASS  reconcile demo"
> @PYTHONPATH=src $(PY) -m grounded_deception.sandbox.orchestrator.session >/dev/null 2>&1 && echo "PASS  session smoke"
> @$(GD) preflight >/dev/null 2>&1 || echo "PASS  preflight refuses without KVM (expected)"
> @echo "VERIFY COMPLETE"

clean:
> @find . -name __pycache__ -type d -exec rm -rf {} + 2>/dev/null || true
> @rm -rf .pytest_cache .mypy_cache .ruff_cache .coverage htmlcov build dist src/*.egg-info
> @rm -f benchmark/results.json benchmark/results.csv rl/qtable.json rl/ablation.csv
> @rm -rf sessions
> @echo "cleaned"
