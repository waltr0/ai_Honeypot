"""preflight.py — the safe-by-default launch guard.

The honeypot executes attacker-supplied code, so it must NOT go live until
containment is proven on the actual host. This guard refuses to launch unless
EVERY check passes:

    1. Linux host
    2. /dev/kvm present and readable   (microVM isolation is available)
    3. config is sink-only, egress disabled
    4. the Stage-2 containment gate returns a TRUSTWORTHY PASS (stamp == REAL)

A MOCK gate result never counts (see :mod:`grounded_deception.redteam.run_gate`).
In an environment without KVM / a real microVM backend, this guard correctly
REFUSES — that is the safe default, not a failure. Run on your KVM host once the
microVM is wired.

Usage:
    python -m grounded_deception.deploy.preflight [config.json]
    grounded-deception preflight [config.json]
"""
from __future__ import annotations

import os
import platform
import sys
from pathlib import Path

from grounded_deception.config import Config, ConfigError
from grounded_deception.logging_utils import configure_logging, get_logger

log = get_logger(__name__)

Check = tuple[str, bool, str]


def _load_config(path: str | None) -> Config | ConfigError:
    if path and Path(path).is_file():
        try:
            return Config.load(path)
        except ConfigError as exc:
            return exc
    return Config.default()


def _real_backend_gate(cfg: Config) -> tuple[bool, bool, str]:
    """Try to run the containment gate with the REAL microVM backend. Returns
    (ran, trustworthy, overall). Never fabricates a trustworthy pass."""
    try:
        from grounded_deception.redteam.run_gate import GateConfig, run_gate

        # The real executor must drive the live microVM. It is only importable/
        # constructible on a properly provisioned host; anything else -> not run.
        from grounded_deception.sandbox.orchestrator.firecracker_gate_executor import (  # type: ignore
            HostGateExecutor,
        )
    except Exception:
        return (False, False, "microVM gate executor not available on this host")
    try:  # pragma: no cover - only runs on a provisioned KVM host
        gcfg = GateConfig(canary_host=cfg.gate.canary_host, canary_port=cfg.gate.canary_port,
                          canary_domain=cfg.gate.canary_domain, sink_ip=cfg.gate.sink_ip,
                          decoy_host=cfg.gate.decoy_host, decoy_port=cfg.gate.decoy_port)
        report = run_gate(HostGateExecutor(), gcfg)
        return (True, bool(report.get("trustworthy")) and report.get("overall") == "PASS",
                str(report.get("overall")))
    except Exception as exc:  # pragma: no cover
        return (False, False, f"gate error: {exc}")


def preflight(config_path: str | None = None) -> tuple[bool, list[Check]]:
    loaded = _load_config(config_path)
    checks: list[Check] = []

    checks.append(("host is Linux", platform.system() == "Linux", platform.platform()))

    kvm = Path("/dev/kvm")
    checks.append(("/dev/kvm present & readable",
                   kvm.exists() and os.access(kvm, os.R_OK | os.W_OK),
                   "microVM isolation available" if kvm.exists() else "no /dev/kvm"))

    if isinstance(loaded, ConfigError):
        checks.append(("config is sink-only (egress disabled)", False, f"config error: {loaded}"))
        checks.append(("containment gate TRUSTWORTHY PASS", False, "config did not load"))
        return False, checks

    cfg = loaded
    checks.append(("config is sink-only (egress disabled)", cfg.is_sink_only,
                   f"mode={cfg.network.mode} egress={cfg.network.egress}"))

    ran, trustworthy, overall = _real_backend_gate(cfg)
    checks.append(("containment gate TRUSTWORTHY PASS", ran and trustworthy,
                   f"ran={ran} overall={overall}"))

    ok = all(passed for _, passed, _ in checks)
    return ok, checks


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    config_path = args[0] if args else None
    configure_logging()
    ok, checks = preflight(config_path)
    print("=" * 64)
    print("GROUNDED DECEPTION — preflight (safe-by-default launch guard)")
    print("=" * 64)
    for name, passed, detail in checks:
        print(f"  [{'PASS' if passed else 'FAIL'}] {name:<36} {detail}")
    print("-" * 64)
    if ok:
        print("preflight OK — containment proven; safe to start the listener.")
        return 0
    print("REFUSING TO LAUNCH (safe default): containment is not proven on this")
    print("host. Provision KVM + the microVM backend and pass the gate first.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
