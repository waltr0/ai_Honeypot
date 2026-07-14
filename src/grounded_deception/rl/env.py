"""env.py — offline honeypot simulator for training the narrate-vs-ground policy.

Episodic MDP. Each step is one incoming attacker command (by observable type).
The agent picks an action: 0=NARRATE, 1=GROUND. Reward is driven by DETECTION
OUTCOME (not wall-clock time — that was the flaw in reward-for-engagement designs):

  * grounding a verification-style command passes the probe (very low detect prob)
    but costs more compute; narrating it is cheap but usually caught.
  * the episode terminates with a large penalty if the honeypot is detected, and
    a bonus if the attacker leaves still fooled.

So the optimal policy learns to GROUND the commands where realism is verifiable
and NARRATE the cheap rest — recovering the sensible rule *from a detection
signal*, and tracing a cost/detectability tradeoff. This is a training proxy for
the fingerprinter; Stage 5 evaluates against the real fingerprinter-agent.
"""
from __future__ import annotations

import random
from dataclasses import dataclass

from grounded_deception.rl.features import CommandType, State, encode

NARRATE, GROUND = 0, 1

# detection probability P(detected | command_type, action).
# Grounding runs the real command, so on the CONTENT axis it is indistinguishable
# (=0). Narration risk concentrates on verifiable commands, where an LLM can't
# fake the real result; recon is served consistently by the persona/world-model
# so it is safe to narrate. These constants encode the threat hypothesis; Stage 5
# validates the resulting policy against the REAL fingerprinter-agent.
DETECT = {
    (CommandType.VERIFY, NARRATE): 0.85,   # cannot fake verification -> caught
    (CommandType.VERIFY, GROUND): 0.00,
    (CommandType.READ,   NARRATE): 0.15,   # narrated file content may be inconsistent
    (CommandType.READ,   GROUND): 0.00,
    (CommandType.RECON,  NARRATE): 0.002,  # persona/world-model keeps recon consistent
    (CommandType.RECON,  GROUND): 0.00,
    (CommandType.WRITE,  NARRATE): 0.15,
    (CommandType.WRITE,  GROUND): 0.00,
    (CommandType.OTHER,  NARRATE): 0.10,
    (CommandType.OTHER,  GROUND): 0.00,
}
COST = {NARRATE: 0.2, GROUND: 1.0}          # grounding runs real code -> costlier
R_DETECT = -15.0                            # terminal penalty if fingerprinted
R_SURVIVE = 10.0                            # bonus for surviving the session

# per-step command-type distribution
TYPE_P = {
    CommandType.RECON: 0.40, CommandType.READ: 0.25, CommandType.VERIFY: 0.20,
    CommandType.WRITE: 0.10, CommandType.OTHER: 0.05,
}


@dataclass
class StepOut:
    state: State
    reward: float
    done: bool
    info: dict


class HoneypotEnv:
    def __init__(self, horizon: int = 20, seed: int = 0) -> None:
        self.horizon = horizon
        self._rng = random.Random(seed)
        self._step = 0
        self._cur = CommandType.RECON

    def reset(self, seed: int | None = None) -> State:
        if seed is not None:
            self._rng = random.Random(seed)
        self._step = 0
        self._cur = self._draw_type()
        return self._state()

    def _draw_type(self) -> CommandType:
        r = self._rng.random()
        acc = 0.0
        for t, p in TYPE_P.items():
            acc += p
            if r <= acc:
                return t
        return CommandType.OTHER

    def _state(self) -> State:
        return encode(self._cur)

    def step(self, action: int) -> StepOut:
        # reward for THIS command under the chosen action
        reward = -COST[action]
        p_detect = DETECT[(self._cur, action)]
        detected = self._rng.random() < p_detect
        if detected:
            return StepOut(self._state(), reward + R_DETECT, True,
                           {"detected": True, "cmd_type": int(self._cur)})

        self._step += 1
        if self._step >= self.horizon:
            return StepOut(self._state(), reward + R_SURVIVE, True,
                           {"detected": False, "survived": True})
        self._cur = self._draw_type()
        return StepOut(self._state(), reward, False, {"detected": False})
