"""policies.py — policies that implement the reconciler's ``Policy.decide()`` seam.

``RLPolicy`` wraps a trained Q-table and, given a real command, classifies it into
the same discrete state the simulator used and returns the greedy action as a
reconciler ``Lane`` (GROUND or NARRATE). It drops into Stage-3's ``Reconciler``
with no changes there. The baselines exist for the ablation.
"""
from __future__ import annotations

import os

from grounded_deception.reconcile.reconciler import Lane
from grounded_deception.rl.features import classify, encode
from grounded_deception.rl.qlearn import QLearningAgent

NARRATE, GROUND = 0, 1


class RLPolicy:
    """Detection-aware learned policy. Implements ``decide(command) -> Lane``."""

    def __init__(self, agent: QLearningAgent) -> None:
        self.agent = agent

    def decide(self, command: str) -> Lane:
        action = self.agent.best_action(encode(classify(command)))
        return Lane.GROUND if action == GROUND else Lane.NARRATE

    @classmethod
    def from_file(cls, path: str | os.PathLike[str]) -> RLPolicy:
        return cls(QLearningAgent.load(path))


class AlwaysGround:
    def decide(self, command: str) -> Lane:
        return Lane.GROUND


class AlwaysNarrate:
    def decide(self, command: str) -> Lane:
        return Lane.NARRATE
