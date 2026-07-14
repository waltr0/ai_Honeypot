"""Typed, validated runtime configuration.

Replaces scattered ``cfg.get("network", {}).get("mode")`` dictionary access with a
dataclass tree that type-checks input at load time and surfaces the safe-by-
default invariants (sink-only network, egress disabled, loopback listener) as
first-class properties.

Loading a config that would *weaken* containment does not raise — the preflight
guard must be able to inspect an unsafe config and refuse — but such a config
reports ``is_sink_only is False`` / ``exposed_publicly is True`` and lists issues
from :meth:`Config.validate`. Only malformed or wrongly-typed input raises
:class:`ConfigError`.
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field, fields, is_dataclass
from pathlib import Path
from typing import Any, get_type_hints

VALID_ENGINES = ("mock", "llama_cpp")
VALID_BACKENDS = ("firecracker", "fake")
_LOOPBACK = ("127.0.0.1", "::1", "localhost")


class ConfigError(ValueError):
    """Raised when a configuration file is malformed or wrongly typed."""


def _dc_from_dict(cls: Any, value: Any) -> Any:
    """Build a (possibly nested) dataclass from a mapping, rejecting unknown keys.

    ``get_type_hints`` resolves the string annotations produced by
    ``from __future__ import annotations`` back into real classes, so nested
    dataclasses are detected and recursed into.
    """
    if not isinstance(value, dict):
        raise ConfigError(f"expected a JSON object for {cls.__name__}, got {type(value).__name__}")
    hints = get_type_hints(cls)
    known = {f.name for f in fields(cls)}
    unknown = set(value) - known
    if unknown:
        raise ConfigError(f"unknown key(s) for {cls.__name__}: {', '.join(sorted(unknown))}")
    kwargs: dict[str, Any] = {}
    for f in fields(cls):
        if f.name not in value:
            continue
        ftype = hints.get(f.name)
        kwargs[f.name] = _dc_from_dict(ftype, value[f.name]) if is_dataclass(ftype) else value[f.name]
    return cls(**kwargs)


@dataclass
class NetworkConfig:
    mode: str = "sink-only"
    egress: bool = False
    sink_ip: str = "10.7.0.1"
    bridge: str = "gd-sink0"


@dataclass
class SandboxConfig:
    backend: str = "firecracker"
    vcpus: int = 1
    mem_mib: int = 128
    pids_max: int = 128
    disk_mib: int = 64
    wall_timeout_s: int = 120
    idle_timeout_s: int = 30


@dataclass
class ListenerConfig:
    bind: str = "127.0.0.1"
    port: int = 2222


@dataclass
class LLMConfig:
    engine: str = "mock"
    model_path: str | None = None


@dataclass
class GateConfig:
    canary_host: str = "203.0.113.10"
    canary_port: int = 443
    canary_domain: str = "canary.invalid"
    sink_ip: str = "10.7.0.1"
    decoy_host: str = "10.7.0.9"
    decoy_port: int = 22


@dataclass
class Config:
    network: NetworkConfig = field(default_factory=NetworkConfig)
    sandbox: SandboxConfig = field(default_factory=SandboxConfig)
    listener: ListenerConfig = field(default_factory=ListenerConfig)
    llm: LLMConfig = field(default_factory=LLMConfig)
    gate: GateConfig = field(default_factory=GateConfig)
    persona: str = "sandbox/personas/vrouter.json"

    # -- construction -----------------------------------------------------
    @classmethod
    def default(cls) -> Config:
        """The safe-by-default configuration (mirrors ``config.example.json``)."""
        return cls()

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Config:
        if not isinstance(data, dict):
            raise ConfigError("top-level config must be a JSON object")
        data = {k: v for k, v in data.items() if not k.startswith("_")}  # drop _comment keys
        cfg: Config = _dc_from_dict(cls, data)
        cfg._typecheck()
        return cfg

    @classmethod
    def load(cls, path: str | Path) -> Config:
        p = Path(path)
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise ConfigError(f"config file not found: {p}") from exc
        except json.JSONDecodeError as exc:
            raise ConfigError(f"invalid JSON in {p}: {exc}") from exc
        return cls.from_dict(raw)

    # -- validation -------------------------------------------------------
    def _typecheck(self) -> None:
        if self.llm.engine not in VALID_ENGINES:
            raise ConfigError(
                f"llm.engine must be one of {VALID_ENGINES}, got {self.llm.engine!r}")
        if self.sandbox.backend not in VALID_BACKENDS:
            raise ConfigError(
                f"sandbox.backend must be one of {VALID_BACKENDS}, got {self.sandbox.backend!r}")
        positives = {
            "sandbox.vcpus": self.sandbox.vcpus,
            "sandbox.mem_mib": self.sandbox.mem_mib,
            "sandbox.pids_max": self.sandbox.pids_max,
            "sandbox.disk_mib": self.sandbox.disk_mib,
            "sandbox.wall_timeout_s": self.sandbox.wall_timeout_s,
            "sandbox.idle_timeout_s": self.sandbox.idle_timeout_s,
            "listener.port": self.listener.port,
        }
        for name, val in positives.items():
            if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
                raise ConfigError(f"{name} must be a positive integer, got {val!r}")
        if not isinstance(self.network.egress, bool):
            raise ConfigError("network.egress must be a boolean")

    def validate(self) -> list[str]:
        """Return a list of human-readable safety issues (empty == safe)."""
        issues: list[str] = []
        if not self.is_sink_only:
            issues.append(
                f"network is not sink-only (mode={self.network.mode!r}, "
                f"egress={self.network.egress}) — egress must be disabled")
        if self.exposed_publicly:
            issues.append(
                f"listener binds a non-loopback address ({self.listener.bind}); "
                "do not expose the honeypot until the containment gate passes")
        if self.llm.engine == "llama_cpp" and not self.llm.model_path:
            issues.append("llm.engine=llama_cpp requires llm.model_path")
        return issues

    # -- derived safety properties ---------------------------------------
    @property
    def is_sink_only(self) -> bool:
        return self.network.mode == "sink-only" and self.network.egress is False

    @property
    def exposed_publicly(self) -> bool:
        bind = self.listener.bind
        if bind in _LOOPBACK:
            return False
        try:
            return not ipaddress.ip_address(bind).is_loopback
        except ValueError:
            return True

    def persona_path(self) -> Path:
        """Resolve the persona file: the configured path if it exists, else the
        persona bundled with the package."""
        from grounded_deception import resources
        candidate = Path(self.persona)
        if candidate.is_file():
            return candidate
        return resources.persona_path(candidate.stem or "vrouter")
