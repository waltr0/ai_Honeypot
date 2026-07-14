"""Tests for the typed configuration loader."""
from pathlib import Path

import pytest

from grounded_deception.config import Config, ConfigError

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "config.example.json"


def test_defaults_match_example_config():
    # The programmatic default and the shipped example must not drift.
    assert Config.load(EXAMPLE) == Config.default()


def test_default_is_safe():
    cfg = Config.default()
    assert cfg.is_sink_only is True
    assert cfg.exposed_publicly is False
    assert cfg.validate() == []


def test_egress_config_is_flagged_not_rejected():
    cfg = Config.from_dict({"network": {"mode": "nat", "egress": True}})
    assert cfg.is_sink_only is False
    assert any("sink-only" in issue for issue in cfg.validate())


def test_public_bind_is_flagged():
    cfg = Config.from_dict({"listener": {"bind": "0.0.0.0"}})
    assert cfg.exposed_publicly is True
    assert any("non-loopback" in issue for issue in cfg.validate())


def test_unknown_engine_rejected():
    with pytest.raises(ConfigError):
        Config.from_dict({"llm": {"engine": "gpt5"}})


def test_unknown_key_rejected():
    with pytest.raises(ConfigError):
        Config.from_dict({"network": {"mdoe": "sink-only"}})   # typo'd key


def test_negative_limit_rejected():
    with pytest.raises(ConfigError):
        Config.from_dict({"sandbox": {"mem_mib": -1}})


def test_llama_engine_requires_model_path():
    cfg = Config.from_dict({"llm": {"engine": "llama_cpp"}})
    assert any("model_path" in issue for issue in cfg.validate())


def test_persona_path_falls_back_to_packaged(tmp_path):
    cfg = Config.from_dict({"persona": "does/not/exist/vrouter.json"})
    resolved = cfg.persona_path()
    assert resolved.is_file() and resolved.name == "vrouter.json"
