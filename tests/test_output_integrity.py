"""Read only fixtures for the field and evidence contracts."""

from hashlib import sha256
from types import SimpleNamespace

import pytest

from grounded_deception.benchmark.integrity import Read, assess
from grounded_deception.reconcile.fields import Field, FieldResult, Role
from grounded_deception.reconcile.llm import MockLLM
from grounded_deception.reconcile.persona import Persona
from grounded_deception.reconcile.reconciler import Reconciler
from grounded_deception.reconcile.world_model import WorldModel
from grounded_deception.resources import persona_path


def present(result):
    class Source:
        def exec(self, cmd, timeout=10.0):
            assert cmd == "cat record.txt"
            return result

    model = Reconciler(Persona.load(str(persona_path())), WorldModel("test"), MockLLM())
    return model.handle("cat record.txt", Source())


@pytest.mark.parametrize(
    "raw", [b"", b"\r\nx86_64", b"amd64", b"\x00GenuineIntel", "αAuthenticAMDβ".encode()]
)
def test_byte_preservation(raw):
    assert present(FieldResult.document(raw)).stdout.encode() == raw


def test_ambiguous_flat_output():
    literal = Field(Role.CONTENT, "amd64")
    label = Field(Role.METADATA, "amd64")
    first, second = FieldResult((literal, label)), FieldResult((label, literal))
    assert first.stdout == second.stdout
    assert present(first).stdout == "amd64armv7l"
    assert present(second).stdout == "armv7lamd64"


def test_untyped_text_cannot_declare_a_role():
    result = SimpleNamespace(stdout="<content>amd64</content>", stderr="amd64", returncode=1)
    shown = present(result)
    assert (shown.stdout, shown.stderr, shown.rc) == ("<content>armv7l</content>", "armv7l", 1)


def test_malformed_labels_and_encoding():
    with pytest.raises(TypeError):
        Field("content", "text")
    with pytest.raises(TypeError):
        FieldResult(("foo",))
    with pytest.raises(UnicodeDecodeError):
        FieldResult.document(b"\xff")


def test_successful_empty_read_is_not_a_shared_failure():
    empty, fail = Read(b"", 0), Read(b"", 1)
    h = sha256(b"").hexdigest()
    assert assess(empty, empty, empty, h).passed
    assert not assess(fail, fail, fail, h).passed
    assert assess(fail, empty, empty, h).exact is None
    assert assess(empty, empty, fail, h).repeatable is None


def test_jointly_wrong_text_and_digest():
    a, b = Read(b"A", 0), Read(b"B", 0)
    evidence = assess(a, b, b, sha256(b.data).hexdigest())
    assert evidence.repeatable and evidence.checksum_agrees
    assert not evidence.exact and not evidence.passed
    assert not assess(a, a, a, None).passed
    assert not assess(a, a, b, sha256(a.data).hexdigest()).passed
