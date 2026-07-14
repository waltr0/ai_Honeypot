"""Grounded Deception — a contained, grounded-execution IoT/SSH honeypot.

The package executes attacker-supplied commands for real inside an
egress-neutralized, ephemeral micro-sandbox and reconciles that execution with an
LLM-invented device persona, closing the functional-execution fingerprint that
betrays pure-LLM and static honeypots.

Public sub-packages
--------------------
``grounded_deception.sandbox``      containment + execution substrate
``grounded_deception.guest``        in-guest exec agent + wire protocol
``grounded_deception.reconcile``    persona + world-model + LLM + reconciler (Stage 3)
``grounded_deception.rl``           detection-aware narrate-vs-ground controller (Stage 4)
``grounded_deception.benchmark``    FEPR probe battery + fingerprinter (Stage 5)
``grounded_deception.redteam``      containment gate (Stage 2)
``grounded_deception.frontend``     session shell + local demo
``grounded_deception.deploy``       safe-by-default preflight launch guard

Safety note: this software runs attacker code. It is containment-first and
safe-by-default; see :mod:`grounded_deception.deploy.preflight` and the
containment gate before any live deployment.
"""
from __future__ import annotations

__version__ = "0.2.0"

__all__ = ["__version__"]
