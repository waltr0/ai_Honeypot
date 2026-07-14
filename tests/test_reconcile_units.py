"""Unit tests for reconcile: persona facts, world-model consistency/persistence,
   and the deterministic LLM."""
import tempfile

from grounded_deception.reconcile.llm import MockLLM, bait_prompt
from grounded_deception.reconcile.persona import Persona
from grounded_deception.reconcile.world_model import WorldModel
from grounded_deception.resources import persona_path

PERSONA = str(persona_path())


# -- persona --------------------------------------------------------------
def test_persona_uname_is_arm():
    p = Persona.load(PERSONA)
    assert "armv7l" in p.answer("uname -a")
    assert p.answer("uname -m").strip() == "armv7l"
    assert p.answer("uname -r").strip() == p.release
    assert p.answer("hostname").strip() == "router"


def test_persona_reads_proc_and_osrelease():
    p = Persona.load(PERSONA)
    assert "ARMv7" in p.answer("cat /proc/cpuinfo")
    assert "OpenWrt" in p.answer("cat /etc/os-release")


def test_persona_returns_none_for_nonpersona():
    p = Persona.load(PERSONA)
    assert p.answer("ls -la") is None
    assert p.answer("cat /tmp/whatever") is None


def test_persona_arch_family_mismatch():
    p = Persona.load(PERSONA)
    assert p.base_is_foreign_to("x86_64") is True     # ARM persona on x86 base
    assert p.base_is_foreign_to("aarch64") is False   # same family


# -- world model ----------------------------------------------------------
def test_world_read_write_and_consistency():
    w = WorldModel("s1")
    assert not w.exists("/a")
    w.write("/a", "hello")
    assert w.read("/a") == "hello"
    assert w.read("/a") == "hello"     # stable


def test_world_dir_listing_stable():
    w = WorldModel("s1")
    w.note_dir_entry("/etc", "passwd")
    w.note_dir_entry("/etc", "shadow")
    assert sorted(w.list_dir("/etc")) == ["passwd", "shadow"]


def test_world_persists_across_sessions():
    with tempfile.TemporaryDirectory() as d:
        w1 = WorldModel("sess", persist_dir=d)
        w1.write("/root/.ssh/id_rsa", "KEYDATA", kind="bait")
        w2 = WorldModel("sess", persist_dir=d)   # reopened -> same content
        assert w2.read("/root/.ssh/id_rsa") == "KEYDATA"


# -- mock llm -------------------------------------------------------------
def test_mock_llm_deterministic_and_unique():
    m = MockLLM()
    prompt = bait_prompt(Persona.load(PERSONA), "/root/.ssh/id_rsa")
    a1 = m.generate(prompt, seed=111)
    a2 = m.generate(prompt, seed=111)
    b = m.generate(prompt, seed=222)
    assert a1 == a2                    # stable within a session (hash matches on re-read)
    assert a1 != b                     # unique across deployments (not a static hash)
    assert "BEGIN OPENSSH PRIVATE KEY" in a1
