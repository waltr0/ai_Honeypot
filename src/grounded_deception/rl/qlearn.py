"""qlearn.py — tabular Q-learning with the correct temporal-difference update.

Reward-for-engagement designs use ``Q <- Q + a*(r - Q)`` (an EMA of immediate
reward: no discount, no bootstrap off the next state -> not Q-learning, and
reward-hackable). This implements the real Bellman update:

    Q(s,a) <- Q(s,a) + a * [ r + gamma * max_a' Q(s',a') - Q(s,a) ]

with epsilon-greedy exploration and epsilon decay. The state space is tiny (see
features.py), so a dict-backed table converges in seconds.
"""
from __future__ import annotations

import json
import os
import random
from pathlib import Path

from grounded_deception.rl.features import State

ACTIONS = (0, 1)  # NARRATE, GROUND


class QLearningAgent:
    def __init__(self, alpha: float = 0.1, gamma: float = 0.95,
                 epsilon: float = 1.0, epsilon_min: float = 0.02,
                 epsilon_decay: float = 0.999, seed: int = 0) -> None:
        self.alpha = alpha
        self.gamma = gamma
        self.epsilon = epsilon
        self.epsilon_min = epsilon_min
        self.epsilon_decay = epsilon_decay
        self._rng = random.Random(seed)
        self.Q: dict[tuple[State, int], float] = {}

    def q(self, state: State, action: int) -> float:
        return self.Q.get((state, action), 0.0)

    # Backwards-compatible private alias.
    _q = q

    def best_action(self, state: State) -> int:
        # argmax with random tie-break (stable under the seeded RNG)
        vals = [(self.q(state, a), a) for a in ACTIONS]
        best = max(v for v, _ in vals)
        return self._rng.choice([a for v, a in vals if v == best])

    def choose(self, state: State) -> int:
        if self._rng.random() < self.epsilon:
            return self._rng.choice(ACTIONS)
        return self.best_action(state)

    def update(self, state: State, action: int, reward: float,
               next_state: State, done: bool) -> None:
        future = 0.0 if done else max(self.q(next_state, a) for a in ACTIONS)
        target = reward + self.gamma * future
        self.Q[(state, action)] = self.q(state, action) + self.alpha * (target - self.q(state, action))

    def decay(self) -> None:
        self.epsilon = max(self.epsilon_min, self.epsilon * self.epsilon_decay)

    # -- persistence (JSON; round-trippable) -----------------------------
    def save(self, path: str | os.PathLike[str]) -> None:
        table = [{"state": list(state), "action": action, "q": v}
                 for (state, action), v in self.Q.items()]
        Path(path).write_text(
            json.dumps({"alpha": self.alpha, "gamma": self.gamma, "Q": table}),
            encoding="utf-8")

    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> QLearningAgent:
        d = json.loads(Path(path).read_text(encoding="utf-8"))
        ag = cls(alpha=d.get("alpha", 0.1), gamma=d.get("gamma", 0.95), epsilon=0.0)
        for row in d["Q"]:
            ag.Q[(tuple(row["state"]), int(row["action"]))] = row["q"]
        return ag
