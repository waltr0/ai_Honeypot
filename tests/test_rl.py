"""Tests for the detection-aware RL controller."""
import random

from grounded_deception.reconcile.llm import MockLLM
from grounded_deception.reconcile.persona import Persona
from grounded_deception.reconcile.reconciler import Lane, Reconciler
from grounded_deception.reconcile.world_model import WorldModel
from grounded_deception.resources import persona_path
from grounded_deception.rl import train
from grounded_deception.rl.env import GROUND, NARRATE, HoneypotEnv
from grounded_deception.rl.features import CommandType, classify, encode
from grounded_deception.rl.policies import RLPolicy
from grounded_deception.rl.qlearn import QLearningAgent

# train once, reuse across tests (fast: tiny table)
_AGENT, _ = train.train(episodes=12000, seed=0)
_AGENT.epsilon = 0.0


# -- classification -------------------------------------------------------
def test_classify_observable_traits():
    assert classify("md5sum /x") is CommandType.VERIFY
    assert classify("/tmp/payload") is CommandType.VERIFY
    assert classify("wget http://x/y") is CommandType.VERIFY
    assert classify("ls -la") is CommandType.RECON
    assert classify("cat /etc/passwd") is CommandType.READ


# -- env ------------------------------------------------------------------
def test_env_deterministic():
    e1, e2 = HoneypotEnv(seed=42), HoneypotEnv(seed=42)
    s1, s2 = e1.reset(seed=7), e2.reset(seed=7)
    assert s1 == s2
    for _ in range(20):
        o1, o2 = e1.step(GROUND), e2.step(GROUND)
        assert (o1.state, o1.reward, o1.done) == (o2.state, o2.reward, o2.done)
        if o1.done:
            break


def test_env_grounding_never_detected():
    env = HoneypotEnv(seed=1)
    env.reset(seed=1)
    for _ in range(200):
        out = env.step(GROUND)
        assert out.info.get("detected", False) is False
        if out.done:
            env.reset(seed=random.randint(0, 999))


# -- q-learning core ------------------------------------------------------
def test_bellman_update_bootstrap():
    ag = QLearningAgent(alpha=0.5, gamma=0.9)
    ag.Q[((9,), 0)] = 10.0
    ag.Q[((9,), 1)] = 4.0
    ag.update((3,), 0, 1.0, (9,), done=False)     # target = 1 + 0.9*max(10,4) = 10
    assert abs(ag.Q[((3,), 0)] - 5.0) < 1e-9      # 0 + 0.5*(10-0)


def test_bellman_update_terminal():
    ag = QLearningAgent(alpha=0.5, gamma=0.9)
    ag.update((3,), 1, 2.0, (9,), done=True)      # target = reward only
    assert abs(ag.Q[((3,), 1)] - 1.0) < 1e-9


def test_qtable_save_load_roundtrip(tmp_path):
    ag = QLearningAgent()
    ag.Q[((2,), 1)] = 3.5
    ag.Q[((0,), 0)] = -1.25
    path = tmp_path / "qtable.json"
    ag.save(path)
    loaded = QLearningAgent.load(path)
    assert loaded.q((2,), 1) == 3.5
    assert loaded.q((0,), 0) == -1.25
    assert loaded.best_action((2,)) == 1


# -- learning outcome -----------------------------------------------------
def test_training_beats_random():
    rng = random.Random(0)
    trained = train.evaluate(_AGENT.best_action)["mean_return"]
    rnd = train.evaluate(lambda s: rng.choice((NARRATE, GROUND)))["mean_return"]
    assert trained > rnd + 2.0


def test_learned_policy_grounds_verifiable():
    assert _AGENT.best_action(encode(CommandType.VERIFY)) == GROUND
    assert _AGENT.best_action(encode(CommandType.READ)) == GROUND
    acts = [_AGENT.best_action(encode(ct)) for ct in CommandType]
    assert NARRATE in acts


# -- integration with the reconciler -------------------------------------
def test_rlpolicy_decides_lanes():
    pol = RLPolicy(_AGENT)
    assert pol.decide("md5sum /root/.ssh/id_rsa") is Lane.GROUND
    assert pol.decide("ls /tmp") is Lane.NARRATE


def test_rlpolicy_plugs_into_reconciler():
    class Exec:
        def exec(self, cmd, timeout=10.0):
            class R:
                stdout, returncode, stderr = f"[ran] {cmd}\n", 0, ""
            return R()

    rec = Reconciler(Persona.load(str(persona_path())),
                     WorldModel("rl-test"), MockLLM(), policy=RLPolicy(_AGENT))
    out = rec.handle("chmod +x /tmp/x", Exec())
    assert out.lane in (Lane.GROUND, Lane.NARRATE)   # routed via the RL policy


# -- ablation direction ---------------------------------------------------
def test_ablation_pareto():
    rl = train.evaluate(_AGENT.best_action)
    ag = train.evaluate(lambda s: GROUND)
    an = train.evaluate(lambda s: NARRATE)
    assert rl["detection_rate"] < 0.10          # ~ as safe as always-ground
    assert an["detection_rate"] > 0.50          # narrating everything gets caught
    assert rl["avg_cost_per_cmd"] < ag["avg_cost_per_cmd"]   # cheaper than always-ground
    assert rl["mean_return"] > ag["mean_return"]             # and better overall
