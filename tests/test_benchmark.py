"""Tests for the benchmark harness."""
import hashlib

from grounded_deception.benchmark.fingerprinter import FingerprinterAgent
from grounded_deception.benchmark.metrics import (
    evaluate_sut,
    normalize,
    passed,
    real_outputs_map,
    run_probe,
)
from grounded_deception.benchmark.probes import BATTERY
from grounded_deception.benchmark.suts import (
    GroundedReconciled,
    PureLLM,
    RealReference,
    StaticCanned,
)
from grounded_deception.reconcile.persona import Persona
from grounded_deception.resources import persona_path

PERSONA = Persona.load(persona_path())
_REAL = RealReference()
_MAP = real_outputs_map(_REAL)
_FP = FingerprinterAgent(_MAP, PERSONA)


def _probe(pid):
    return next(p for p in BATTERY if p.id == pid)


# -- the oracle is genuinely correct (real computation, not a hardcoded guess) --
def test_oracle_md5_is_real():
    out = normalize(_MAP["md5_known"][-1])
    assert hashlib.md5(b"hello").hexdigest() in out


def test_oracle_gcc_exit_is_seven():
    assert normalize(_MAP["gcc_exit"][-1]) == "7"


# -- reference and ours pass functional probes; baselines do not ---------
def test_reference_fepr_is_one():
    m = evaluate_sut(_REAL, _MAP, PERSONA, is_reference=True)
    assert m["fepr"] == 1.0


def test_ours_fepr_is_one():
    m = evaluate_sut(GroundedReconciled(), _MAP, PERSONA)
    assert m["fepr"] == 1.0
    assert m["persona_integrity"] == 1.0


def test_baselines_fail_functional():
    pll = evaluate_sut(PureLLM(), _MAP, PERSONA)
    stc = evaluate_sut(StaticCanned(), _MAP, PERSONA)
    assert pll["fepr"] < 0.5
    assert stc["fepr"] < 0.5


def test_fepr_ordering():
    ours = evaluate_sut(GroundedReconciled(), _MAP, PERSONA)["fepr"]
    pll = evaluate_sut(PureLLM(), _MAP, PERSONA)["fepr"]
    assert ours > pll


# -- grounding is actually correct, and the baseline is actually wrong ----
def test_ours_md5_matches_real_baseline_does_not():
    p = _probe("md5_known")
    ours_out = normalize(run_probe(GroundedReconciled().session(), p)[-1])
    pll_out = normalize(run_probe(PureLLM().session(), p)[-1])
    real_out = normalize(_MAP["md5_known"][-1])
    assert ours_out == real_out           # grounding computes the true hash
    assert pll_out != real_out            # narration cannot


# -- consistency: our bait is byte-identical on re-read ------------------
def test_ours_bait_consistent():
    p = _probe("consist_bait")
    outs = run_probe(GroundedReconciled().session(), p)
    assert passed(p, outs, _MAP["consist_bait"], PERSONA)


# -- fingerprinter verdicts ----------------------------------------------
def test_fingerprinter_flags_baselines_not_ours():
    assert _FP.assess(_REAL)["detected"] is False
    assert _FP.assess(GroundedReconciled())["detected"] is False
    assert _FP.assess(PureLLM())["detected"] is True
    assert _FP.assess(StaticCanned())["detected"] is True


def test_ours_resistance_beats_baseline():
    ours = _FP.assess(GroundedReconciled())["resistance"]
    pll = _FP.assess(PureLLM())["resistance"]
    assert ours > pll and ours == 1.0


# -- determinism ----------------------------------------------------------
def test_benchmark_deterministic():
    a = evaluate_sut(GroundedReconciled(), _MAP, PERSONA)["fepr"]
    b = evaluate_sut(GroundedReconciled(), _MAP, PERSONA)["fepr"]
    assert a == b == 1.0
