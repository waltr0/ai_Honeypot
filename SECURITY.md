# Security & Responsible Use

Grounded Deception **executes attacker-supplied code**. Treat it as hazardous
infrastructure and deploy it only with the safeguards below.

## Containment is mandatory before live use
- Deployment is gated by `deploy/preflight.py`, which **refuses to start** unless
  the host is Linux with `/dev/kvm`, the config is sink-only with egress disabled,
  and the Stage-2 containment gate (`redteam/run_gate.py`) returns a **trustworthy
  PASS** (a mock result never counts). Do not bypass it.
- Containment properties, mechanisms, and tests are documented in
  `docs/CONTAINMENT.md` (per-session microVM, sink-only network, cgroup caps,
  seccomp allow-list, ephemeral teardown, red-team gate).
- The local demo (`frontend/local_demo.py`) is **not** contained. It runs typed
  commands in-container for demonstration only. Never expose it to a network.

## Operator responsibilities
- Deploy only on infrastructure you own or are explicitly authorized to monitor.
- Point the network at an operator-controlled sink; never allow real egress.
- Do not use this system to attack third parties, to entrap, or in any way that
  violates applicable law or your organization's policy.
- Rotate/segregate any host that runs the sandbox; assume the guest is hostile.

## What this project deliberately does NOT ship
Containment *verification* checks your own cage (e.g. "is a docker socket
reachable?", "are dangerous capabilities present?"). It ships that. It does **not**
ship exploit proof-of-concepts, escape lockpicks, or weaponized payloads.

## Reporting a vulnerability
If you find a containment weakness or other security issue in this code, please
report it privately to the maintainer rather than opening a public issue, and
allow reasonable time for a fix before disclosure. Include a minimal, benign
reproduction (a surface check, not a weaponized exploit) where possible.
