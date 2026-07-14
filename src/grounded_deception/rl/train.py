"""train.py — train the detection-aware policy offline and run the ablation.

Produces a trained Q-table (``qtable.json``), a learning curve, and the ablation
table comparing the learned policy against Always-Ground, Always-Narrate, and the
Rule-Based baseline on the simulator's own metrics (detection rate, grounding
cost, mean return). This is the Stage-4 ablation; Stage-5 re-evaluates the same
policies against the real fingerprinter-agent.

Run: ``python -m grounded_deception.rl.train`` (or ``grounded-deception rl-train``).
"""
from __future__ import annotations

import argparse
import csv
import statistics
from collections.abc import Callable
from pathlib import Path

from grounded_deception.logging_utils import configure_logging, get_logger
from grounded_deception.rl.env import COST, GROUND, NARRATE, HoneypotEnv
from grounded_deception.rl.features import CommandType, State, encode
from grounded_deception.rl.qlearn import QLearningAgent

log = get_logger(__name__)


def train(episodes: int = 20000, horizon: int = 20,
          seed: int = 0) -> tuple[QLearningAgent, list[float]]:
    env = HoneypotEnv(horizon=horizon, seed=seed)
    agent = QLearningAgent(alpha=0.05, epsilon_min=0.05, epsilon_decay=0.9998, seed=seed + 1)
    curve: list[float] = []
    window: list[float] = []
    for ep in range(episodes):
        state = env.reset(seed=seed + ep)
        total = 0.0
        while True:
            action = agent.choose(state)
            out = env.step(action)
            agent.update(state, action, out.reward, out.state, out.done)
            state = out.state
            total += out.reward
            if out.done:
                break
        agent.decay()
        window.append(total)
        if len(window) == 200:
            curve.append(statistics.mean(window))
            window = []
    return agent, curve


def evaluate(action_fn: Callable[[State], int], episodes: int = 3000,
             horizon: int = 20, base_seed: int = 100000) -> dict[str, float]:
    env = HoneypotEnv(horizon=horizon)
    detected = grounds = commands = 0
    returns: list[float] = []
    for i in range(episodes):
        state = env.reset(seed=base_seed + i)
        total = 0.0
        while True:
            a = action_fn(state)
            grounds += (a == GROUND)
            commands += 1
            out = env.step(a)
            state = out.state          # advance to the next command
            total += out.reward
            if out.done:
                detected += int(out.info.get("detected", False))
                break
        returns.append(total)
    return {
        "detection_rate": detected / episodes,
        "ground_fraction": grounds / commands,
        "avg_cost_per_cmd": (grounds * COST[GROUND] + (commands - grounds) * COST[NARRATE]) / commands,
        "mean_return": statistics.mean(returns),
    }


def rule_based(state: State) -> int:     # ground verification-style commands, else narrate
    return GROUND if state[0] == int(CommandType.VERIFY) else NARRATE


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="Train the detection-aware RL controller.")
    ap.add_argument("--episodes", type=int, default=20000)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--out-dir", default="rl", help="directory for qtable.json + ablation.csv")
    args = ap.parse_args(argv)
    configure_logging()

    agent, curve = train(episodes=args.episodes, seed=args.seed)
    agent.epsilon = 0.0

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    qtable_path = out_dir / "qtable.json"
    agent.save(qtable_path)

    # show what the policy learned per command type
    print("Learned policy per command type:")
    for ct in CommandType:
        s = encode(ct)
        qn, qg = agent.q(s, 0), agent.q(s, 1)
        a = agent.best_action(s)
        print(f"    {ct.name:<8} -> {'GROUND' if a == GROUND else 'NARRATE':<8}"
              f"  Q(narrate)={qn:+.2f}  Q(ground)={qg:+.2f}")
    print()

    policies: dict[str, Callable[[State], int]] = {
        "RL (learned)": agent.best_action,
        "Always-Ground": lambda s: GROUND,
        "Always-Narrate": lambda s: NARRATE,
        "Rule-Based": rule_based,
    }
    print("Learning curve (mean return per 200 eps):",
          " ".join(f"{c:+.1f}" for c in curve[::max(1, len(curve) // 8)]))
    print()
    header = f"{'policy':<16}{'detect_rate':>12}{'ground_frac':>12}{'cost/cmd':>10}{'mean_return':>13}"
    print(header)
    print("-" * len(header))
    rows: list[dict] = []
    for name, fn in policies.items():
        m = evaluate(fn)
        print(f"{name:<16}{m['detection_rate']:>12.3f}{m['ground_fraction']:>12.3f}"
              f"{m['avg_cost_per_cmd']:>10.3f}{m['mean_return']:>13.2f}")
        rows.append({"policy": name, **m})

    csv_path = out_dir / "ablation.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["policy", "detection_rate", "ground_fraction",
                                           "avg_cost_per_cmd", "mean_return"])
        w.writeheader()
        w.writerows(rows)
    log.info("saved %s and %s", qtable_path, csv_path)


if __name__ == "__main__":
    main()
