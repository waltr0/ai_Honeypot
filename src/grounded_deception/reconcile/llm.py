"""llm.py — the generative half of the deception, behind a mockable interface.

Two engines:
  * MockLLM     — deterministic, dependency-free. Seeded by (persona, session,
                  path) so generated bait is STABLE within a session (a second
                  ``md5sum`` matches) yet UNIQUE across deployments (not a known
                  static-honeypot hash). Used for all tests + CI.
  * LlamaCppLLM — the real local model (TinyLlama etc.) via ``llama-cpp-python``.
                  Guarded import so this module loads without the dependency.

Prompt builders wrap the persona as a hidden system prompt ("you ARE this
device"); every generation is written into the world model so it stays
consistent on re-read.
"""
from __future__ import annotations

import hashlib
import textwrap
from typing import TYPE_CHECKING, Protocol, runtime_checkable

if TYPE_CHECKING:
    from grounded_deception.reconcile.persona import Persona


@runtime_checkable
class LLMEngine(Protocol):
    kind: str

    def generate(self, prompt: str, *, max_tokens: int = 256, seed: int = 0) -> str: ...


# --------------------------------------------------------------------------
# Prompt construction
# --------------------------------------------------------------------------
def system_prompt(persona: Persona) -> str:
    return textwrap.dedent(f"""\
        You are the operating system of a {persona.display_name}.
        Hostname: {persona.hostname}. Arch: {persona.arch}. Kernel: {persona.kernel_string}.
        You output ONLY what such a device would output for the given command —
        no explanations, no markdown, no assistant voice. Stay in character.""")


def bait_prompt(persona: Persona, path: str) -> str:
    return f"{system_prompt(persona)}\n\nContents of the file {path}:"


def narration_prompt(persona: Persona, command: str, context: str = "") -> str:
    ctx = f"\nRecent session state:\n{context}\n" if context else ""
    return f"{system_prompt(persona)}{ctx}\n$ {command}\n"


# --------------------------------------------------------------------------
# Deterministic mock engine
# --------------------------------------------------------------------------
class MockLLM:
    """Deterministic stand-in. Produces plausible, seed-stable content."""

    kind = "MOCK"

    def generate(self, prompt: str, *, max_tokens: int = 256, seed: int = 0) -> str:
        low = prompt.lower()
        if "id_rsa" in low or "private key" in low or "-----begin" in low:
            return self._fake_private_key(seed)
        if "id_rsa.pub" in low or "public key" in low:
            return self._fake_public_key(seed)
        if "/etc/shadow" in low:
            return self._fake_shadow(seed)
        if "password" in low or "credential" in low:
            return self._fake_credentials(seed)
        if "config" in low:
            return self._fake_config(seed)
        # generic: a short plausible line, seed-stable
        return f"{self._token(seed, 0)}\n"

    # -- generators (deterministic on seed) ------------------------------
    @staticmethod
    def _stream(seed: int, n: int) -> str:
        out: list[str] = []
        h = hashlib.sha256(str(seed).encode()).digest()
        while sum(len(s) for s in out) < n:
            h = hashlib.sha256(h).digest()
            out.append(h.hex())
        return "".join(out)[:n]

    @staticmethod
    def _token(seed: int, i: int) -> str:
        return hashlib.sha256(f"{seed}:{i}".encode()).hexdigest()[:16]

    def _fake_private_key(self, seed: int) -> str:
        body = self._stream(seed, 64 * 6)
        lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
        return f"-----BEGIN OPENSSH PRIVATE KEY-----\n{lines}\n-----END OPENSSH PRIVATE KEY-----\n"

    def _fake_public_key(self, seed: int) -> str:
        return f"ssh-rsa AAAAB3NzaC1yc2E{self._stream(seed, 180)} root@{self._token(seed, 9)}\n"

    def _fake_shadow(self, seed: int) -> str:
        return f"root:$6${self._token(seed, 1)}${self._stream(seed, 43)}:19000:0:99999:7:::\n"

    def _fake_credentials(self, seed: int) -> str:
        return (f"admin:{self._token(seed, 2)}\n"
                f"support:{self._token(seed, 3)}\n")

    @staticmethod
    def _fake_config(seed: int) -> str:
        return (f"config interface 'lan'\n"
                f"    option ipaddr '192.168.{seed % 254}.1'\n"
                f"    option netmask '255.255.255.0'\n")


# --------------------------------------------------------------------------
# Real engine (optional dependency)
# --------------------------------------------------------------------------
class LlamaCppLLM:
    """Local model via ``llama-cpp-python``. Import guarded so the package is only
    required when this engine is actually used."""

    kind = "REAL"

    def __init__(self, model_path: str, n_ctx: int = 2048, n_threads: int | None = None) -> None:
        try:
            from llama_cpp import Llama
        except ImportError as exc:  # pragma: no cover - depends on optional pkg
            raise RuntimeError(
                "llama-cpp-python not installed; `pip install \"grounded-deception[llm]\"` "
                "and provide a GGUF model, or use MockLLM."
            ) from exc
        self._llm = Llama(model_path=model_path, n_ctx=n_ctx, n_threads=n_threads, verbose=False)

    def generate(self, prompt: str, *, max_tokens: int = 256, seed: int = 0) -> str:  # pragma: no cover
        out = self._llm(prompt, max_tokens=max_tokens, seed=seed,
                        stop=["</s>", "\n$", "\n#"], echo=False)
        return out["choices"][0]["text"]  # type: ignore[index]
