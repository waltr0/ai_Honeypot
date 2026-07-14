# Benchmark Results (Stage 5)

**Status: in-silico / development results, not final publication numbers.** See
"What is real vs. stand-in" below. Regenerate with `grounded-deception benchmark`.

## Headline

| system | FEPR | consistency | persona integrity | fingerprinted | resistance |
|---|---|---|---|---|---|
| Real device (reference) | 1.00 | 1.00 | — | (real) | 1.00 |
| **Grounded+Reconciled (ours)** | **1.00** | **1.00** | **1.00** | **no** | **1.00** |
| Pure-LLM (no grounding) | 0.00 | 1.00 | 0.67 | **yes** | 0.15 |
| Static canned (Cowrie-style) | 0.00 | 1.00 | 0.33 | **yes** | 0.15 |

FEPR = functional-execution pass rate. Resistance = 1 − fraction of discriminating
probes that betrayed the system. The fingerprinter flags a honeypot on the first
verifiably-wrong answer.

## FEPR by category

| system | ARITH | INTERP | CRYPTO | BYTES | COMPILE | STATE |
|---|---|---|---|---|---|---|
| Real device (reference) | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |
| **Grounded+Reconciled (ours)** | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |
| Pure-LLM (no grounding) | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |
| Static canned | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |

## What the result shows
Grounding closes the functional-execution gap: our system answers every
functional probe exactly as the real device does (including the true MD5/SHA of
arbitrary input and a real `gcc` compile-and-run), so the fingerprinter cannot
separate it from real hardware on these probes. The pure-LLM and static baselines
fail the functional probes and are flagged on the first one. Because the pure-LLM
baseline is *our own system with grounding disabled* (same persona, same model),
the FEPR gap is attributable to grounding alone, not to a weaker persona or model.

## What is real vs. stand-in (read this before citing numbers)
**Real in these results:**
- All functional probe *oracles* are produced by genuine execution — the MD5s,
  SHA-256s, `gcc` exit code, byte counts, and arithmetic are really computed. The
  test suite asserts the oracle equals an independently computed hash.
- Our system's grounded answers come from really executing the commands
  (subprocess against real coreutils/gcc/python3) and really running the Stage-3
  reconciler (persona interception, world-model consistency, arch rejection).

**Stand-in (must be replaced for publication):**
- Grounding runs **in-container**, not yet in the Firecracker microVM. This
  affects *containment*, not *output*, so it is a valid stand-in for FEPR and
  detectability — but the containment gate (Stage 2, property tests) must pass on
  a real KVM host before any live deployment.
- The pure-LLM baseline uses the **deterministic MockLLM**, not a real GGUF model.
- Real **Cowrie** (over SSH) and a **physical device** are not yet wired; the
  harness supports them behind the same `.session().run()` interface.

## Honest caveats about the baseline numbers
These matter and are stated plainly so the paper does not overclaim:

1. **The pure-LLM 0.00 on ARITH/INTERP understates a real LLM.** A real model can
   often do simple arithmetic and `2**16`. The MockLLM does not compute, so it
   scores 0 there. **The durable, model-independent gap is CRYPTO, BYTES, COMPILE,
   and (without a world-model) STATE** — categories no LLM can fake because they
   require executing real algorithms/toolchains on arbitrary input. The paper's
   claim rests on those categories, and the per-category table is reported so the
   distinction is visible rather than hidden in an aggregate.
2. **Consistency = 1.00 for the baselines is a best case for them.** The
   deterministic mock repeats itself exactly; a real LLM sampled at nonzero
   temperature would be *less* consistent on re-query, so real pure-LLM resistance
   would be ≤ what we show. We deliberately give the baseline its best case rather
   than inflate our margin.
3. **Consistency is necessary but not sufficient.** Static honeypots are perfectly
   consistent yet fail FEPR; FEPR is the discriminator, not consistency.

## For final numbers (Stage 5 on hardware)
Plug into the same interfaces on a KVM host: (a) the Firecracker backend as the
grounded executor after the containment gate passes; (b) a real GGUF model for
both our narration and the pure-LLM baseline; (c) a real Cowrie SUT over SSH; (d)
a physical device (or vendor firmware image) as the reference. Then re-run the
identical battery and fingerprinter. Expected direction: our FEPR ≈ real; pure-LLM
recovers ARITH/INTERP but still fails CRYPTO/BYTES/COMPILE; Cowrie fails most
functional probes; our resistance ≫ both honeypot baselines.
