# File integrity study, version 2.0

This experiment tests whether a presentation layer can preserve ordinary file contents while rendering a device label. All inputs are immutable public documents or constructed strings. No network service, remote shell, generated traffic, model inference or guest is involved. The optional fetch flag downloads release archives before measurement. The read labels are never executed.

## Reproduce

Use a fresh Python 3.12 environment. The measured interpreter was CPython 3.12.14. Run these commands at the repository root.

```sh
python -m pip install -r research/fidelity_v2/requirements.txt
python research/fidelity_v2/run.py archives reproduction --fetch --timing
python research/fidelity_v2/verify.py archives reproduction
python research/fidelity_v2/verify.py archives research/fidelity_v2/data
```

Omit the fetch flag for an offline run after placing all five archives from [inputs.json](inputs.json) in the first directory. The archive names, public sources, SHA256 digests, path prefixes and extensions are fixed there. A digest mismatch stops the run. A repository host can repackage a release, so preserve the original inputs. Never bypass the hash check to report a replication. Use assertions. Each run needs an empty output directory. Timings and local machine information vary. The verifier uses only the Python standard library and reuses the archive reader. It recomputes expected hashes independently of both systems. Executing the comparison again is necessary to reproduce observed behavior.

## Implementation boundary

The trusted fixture can return a FieldResult document instead of anonymous text. The reconciler then transforms complete metadata fields and copies content fields verbatim. It never accepts markup embedded in user text as a trusted field declaration. A field is a semantic unit, not an arbitrary stream chunk. Untyped output and diagnostics retain the original treatment. The change does not classify arbitrary shell output, preserve binary content or alter a running service. The separate evidence function distinguishes a failed reference from a successful empty read. It leaves the historical benchmark unchanged.

The comparison invokes Cowrie 3.1.12 from PyPI. A regular virtual file is populated with bytes in memory. The command inherits the project's read and output logic. A capture object replaces terminal writes, exit and session initialization. This comparison measures only normal file output. There is no Cowrie network, checksum, persona or timing comparison. The dependency is confined to this experiment.

## Results

| Text collection | Files | Original changes | Word rule changes | Changes in size | Typed changes | Cowrie changes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Python 3.12.8 | 503 | 6 | 6 | 2 | 0 | 0 |
| Git 2.47.1 | 893 | 0 | 0 | 0 | 0 | 0 |
| CMake 3.31.5 | 2096 | 14 | 14 | 0 | 0 | 0 |
| Meson 1.7.0 | 152 | 16 | 16 | 0 | 0 | 0 |
| QEMU 9.2.0 | 281 | 32 | 32 | 2 | 0 | 0 |
| Total | 3925 | 68 | 68 | 4 | 0 | 0 |

All 68 changed replies were repeatable. The checksum associated with the stored document disagreed with the displayed bytes in all 68. The two substitution policies changed the same set of files, but differed on two returned texts. The five collections are a census of selected paths in these releases, not a sample of live sessions. The first two collections repeat the [version 1 dataset](https://doi.org/10.17632/7trpvbxfn5.1). The other three add 2529 files. No performance advantage over Cowrie is implied.

## Reading the evidence

* [documents.csv](data/documents.csv) has one row per eligible file. The source and four output hashes cover the strict UTF8 bytes. Changed flags compare bytes directly. Size, digest mismatch and stability refer to the original policy. Occurrences count literal matches in the input. The run checks status and repeatability for both prototype paths and checks repeated read equality in Cowrie.
* [roles.csv](data/roles.csv) crosses four strings with eight layouts. Two of the fields contain the same token in different roles. Both requirements hold in 32 of 32 typed cases, 12 word cases and zero global or copy cases. The other three rows per case intentionally use wrong labels. Each ablation loses at least one requirement in every example.
* [collisions.csv](data/collisions.csv) records eight cases under five policies. Each pair has identical flattened input but the correct output depends on field order. The positional baseline assumes that only the first line is metadata.
* [checks.csv](data/checks.csv) records ten deterministic checks on the evidence rule. A blank cell means that the evidence was unavailable. A matching digest alone cannot validate two consistently wrong answers.
* [summary.json](data/summary.json) aggregates file outcomes. [timings.csv](data/timings.csv) records twelve randomized blocks for each of four in process policies after a warmup. Each pass renders all documents with an architecture label and newline prepended. The input fields are constructed before timing. Interpreting processor time for short passes is unreliable because of timer resolution. [allocations.csv](data/allocations.csv) records one separate peak of traced Python allocations per policy, excluding input preparation. [platform.json](data/platform.json) identifies the environment. No throughput or network latency inference follows.

A reader can reproduce the file counts with the included verifier and check the trusted field boundary with the tests in tests/test_output_integrity.py. The baseline study remains in research/output_integrity at its original scope.
