# Development benchmark

These are the historical aggregate values recorded at [5ed4c84](https://github.com/waltr0/ai_Honeypot/blob/5ed4c84c62681a6739c623721087780a2a37f093/docs/BENCHMARK_RESULTS.md). Counts are recovered from rounded rates and the number of checks. The repository does not contain the original session transcripts. See the separate [output integrity study](../research/output_integrity/) for the new measurements and individual data.

| Configuration | Functional | Repeat | Persona | Combined |
|---|---:|---:|---:|---:|
| Local reference | 11/11 | 2/2 | Not scored | 13/13 |
| Grounded prototype | 11/11 | 2/2 | 3/3 | 13/13 |
| Deterministic narrator | 0/11 | 2/2 | 2/3 | 2/13 |
| Fixed responses | 0/11 | 2/2 | 1/3 | 2/13 |

## Reading the scores

Functional checks compare selected text after trimming outer whitespace. The eleven tasks cover arithmetic, interpretation, digests, byte handling, compilation and state. Each category has two tasks except compilation, which has one. The reference and grounded prototype share a local executor. Agreement may include shared errors. The repeat rule requires identical nonempty text after trimming. Repeating an error qualifies. Persona checks examine two identity responses and one rejection message.

The combined score is calculated separately on a new pass using the functional and repeat checks. It excludes the three persona checks. The binary flag records any mismatch. Neither figure estimates whether a real observer would recognize the decoy.

## What the labels mean

The historical label Real device denotes the local reference. Pure LLM denotes a deterministic mock with direct persona answers and a different routing path. Static canned denotes a table of fixed replies with a default error. The mock comparison cannot isolate a causal effect of grounding. No physical device, live language model or Cowrie instance was measured. The proposed microVM isolation was not evaluated in this benchmark.
