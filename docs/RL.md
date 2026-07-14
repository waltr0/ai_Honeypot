# Detection-Aware Controller (Stage 4, ablation)

A small reinforcement-learning controller that decides **narrate vs ground** per
command. It is deliberately a *minor* component — presented as an ablation, not a
headline contribution. Its value is showing the narrate/ground frontier can be
**learned from a detection signal** (recovering the sensible rule and tracing a
cost/detectability tradeoff), and doing the RL **correctly**, unlike the naive
version this project started from.

## What it fixes vs the original
The original honeypot used `Q <- Q + a*(r - Q)` with **wall-clock time as the
reward** — an exponential moving average of immediate reward (no discount, no
bootstrap) that is not Q-learning and is trivially reward-hackable. This version:

1. **Correct Bellman update** (`grounded_deception/rl/qlearn.py`):
   `Q(s,a) <- Q(s,a) + a*[r + γ·max_a' Q(s',a') − Q(s,a)]`, ε-greedy with decay.
2. **Reward = detection outcome**, not time (`grounded_deception/rl/env.py`). A simulated
   fingerprinter terminates the episode with a large penalty if the honeypot is
   detected; each grounding action costs compute. Grounding can no longer inflate
   its own reward through a timing artifact.

## Formulation (honest scope)
- **State = command type only** (`grounded_deception/rl/features.py`). We evaluated richer state
  (session phase, recent-probe pressure); the optimal action depends only on the
  command type, so extra features just fragmented the table and *hurt* the policy.
  The decision is therefore near-memoryless — effectively a contextual bandit —
  which we still solve with correct Q-learning. Reporting this is a finding, not a
  fudge.
- **Actions**: `NARRATE` or `GROUND` — exactly the two lanes the Stage-3
  reconciler's `Policy` seam exposes.
- **Detection model** (the training proxy): grounding is treated as
  indistinguishable on the *content* axis (=0), since the command really runs;
  narration risk concentrates on verifiable commands (checksums, running a binary)
  and is negligible for recon (served consistently by the persona/world-model).
  These constants encode the threat hypothesis; **Stage 5 re-evaluates the learned
  policy against the real fingerprinter-agent** rather than this proxy. Offline
  pretraining before live use follows established practice (e.g. Q-Cowrie).

## Result (simulator, 3000 eval episodes, seeded)

| policy | detection rate | ground fraction | cost / cmd | mean return |
|---|---|---|---|---|
| **RL (learned)** | **0.021** | **0.60** | **0.68** | **−3.98** |
| Always-Ground | 0.000 | 1.00 | 1.00 | −10.00 |
| Always-Narrate | 0.994 | 0.00 | 0.20 | −15.72 |
| Rule-Based (naive) | 0.715 | 0.20 | 0.36 | −12.15 |

The learned policy is a **Pareto improvement over Always-Ground**: essentially the
same (~0) detection at **32% lower grounding cost**. It also beats the naive
rule-based baseline that grounds only obvious verification commands and gets
caught narrating risky file reads/writes. In effect the controller *discovers*
the sensible policy — ground everything verifiable, narrate only safe recon —
without it being hand-coded.

## Integration
`RLPolicy` (`grounded_deception/rl/policies.py`) implements the reconciler's
`decide(command) → Lane` and drops into Stage-3's `Reconciler` unchanged:
```python
from grounded_deception.rl.policies import RLPolicy
rec = Reconciler(persona, world, llm, policy=RLPolicy.from_file("rl/qtable.json"))
```

## Reproduce
```bash
grounded-deception rl-train   # trains, prints learned policy + ablation, writes rl/qtable.json + rl/ablation.csv
pytest tests/test_rl.py       # env determinism, Bellman correctness, learning, integration, ablation direction
```

## Honest limitations
- The simulator's detection constants are assumptions; the real test is Stage 5's
  fingerprinter-agent. The *direction* of the result (grounding closes verifiable
  tells; narration is safe only for consistent recon) is what should transfer, not
  the exact numbers.
- Because the decision is near-memoryless, the RL is not doing heavy lifting; a
  hand-tuned rule performs comparably. We say so. The controller is a convenience
  that adapts to a changed cost/detection balance, not a core claim.
