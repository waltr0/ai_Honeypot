"""cli.py — the unified ``grounded-deception`` command-line entry point.

Subcommands route to each stage's own ``main(argv)`` so there is one authoritative
place for every flag; the dispatcher forwards all remaining arguments verbatim
(including ``--help``) to the chosen subcommand. Heavy modules are imported lazily
inside the dispatch, so ``grounded-deception version`` and ``--help`` are instant.
"""
from __future__ import annotations

import importlib
import sys

from grounded_deception import __version__
from grounded_deception.logging_utils import configure_logging

# name -> (module path or None for built-ins, one-line help)
_COMMANDS: dict[str, tuple[str | None, str]] = {
    "version": (None, "print the package version and exit"),
    "demo": ("grounded_deception.frontend.local_demo",
             "interactive local honeypot shell (DEMO ONLY, not contained)"),
    "benchmark": ("grounded_deception.benchmark.run_benchmark",
                  "run the FEPR / fingerprinting benchmark"),
    "rl-train": ("grounded_deception.rl.train",
                 "train the detection-aware controller + ablation"),
    "gate": ("grounded_deception.redteam.run_gate",
             "containment gate (library entrypoint; refuses direct fabrication)"),
    "preflight": ("grounded_deception.deploy.preflight",
                  "safe-by-default launch check (refuses without KVM + gate)"),
    "sink": ("grounded_deception.sandbox.sink.sink", "run the simulated-internet sink"),
    "agent": ("grounded_deception.guest.agent", "in-guest exec agent (vsock/tcp)"),
}


def _print_help() -> None:
    width = max(len(name) for name in _COMMANDS)
    lines = [
        "usage: grounded-deception [--log-level LEVEL] <command> [args...]",
        "",
        "Contained, grounded-execution IoT/SSH honeypot with LLM persona reconciliation.",
        "",
        "commands:",
    ]
    lines += [f"  {name:<{width}}  {help_text}" for name, (_mod, help_text) in _COMMANDS.items()]
    lines += ["", "Run 'grounded-deception <command> --help' for command-specific options."]
    print("\n".join(lines))


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)

    # Optional global flag that may precede the command.
    log_level: str | None = None
    while argv and (argv[0] == "--log-level" or argv[0].startswith("--log-level=")):
        if argv[0] == "--log-level":
            if len(argv) < 2:
                print("error: --log-level requires a value", file=sys.stderr)
                return 2
            log_level, argv = argv[1], argv[2:]
        else:
            log_level, argv = argv[0].split("=", 1)[1], argv[1:]

    if not argv or argv[0] in ("-h", "--help"):
        _print_help()
        return 0

    command, rest = argv[0], argv[1:]
    if command not in _COMMANDS:
        print(f"error: unknown command {command!r}\n", file=sys.stderr)
        _print_help()
        return 2

    configure_logging(log_level)

    if command == "version":
        print(f"grounded-deception {__version__}")
        return 0

    module = importlib.import_module(_COMMANDS[command][0])  # type: ignore[arg-type]
    result = module.main(rest)
    return int(result) if isinstance(result, int) else 0


if __name__ == "__main__":
    raise SystemExit(main())
