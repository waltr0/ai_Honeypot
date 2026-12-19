# Preserving file contents during identity rendering in SSH honeypots

An SSH honeypot can display a device label while also returning file contents. The offline study asked when a renderer could change one without editing the other. Global substitution changed 68 of 3,925 files. Both the field-aware prototype and the Cowrie file reader kept all ordinary files intact.

[Published dataset, version 2](https://doi.org/10.17632/7trpvbxfn5.2) · [Full experiment and rerun instructions](https://github.com/waltr0/ai_Honeypot/tree/4e01a42232cbdc6eb2f6c40a65fc7c4ecb82e27c/research/fidelity_v2)

## Reading the tables

- **files.csv** keeps the collection and six comparison fields from the study's document table in their original order. Each changed flag records a byte difference. Only four of the 68 changes affected length. A second read repeated all 68 changes.
- **roles.csv** records 32 constructed replies per policy. The metadata and content columns mark each requirement separately. Both must hold for a successful reply. The field-aware prototype met both in 32 cases and the whole-word rule in 12. Deliberately incorrect roles broke that guarantee.

Cowrie only participated in the ordinary-file comparison. These checks say nothing about live sessions or how convincing a generated device would appear. The prototype relies on correct field labels.

Source: five release collections in the linked dataset, licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). This extract omits filenames, digests and input text. The two older collections appear once.

## Check the reported results

From this folder, use Python 3.10 or newer. The script reads the included CSV files with the standard library and requires no network access.

    python verify_counts.py

Expected output

    3,925 files | 68 global changes | 0 field-aware changes | 32/32 mixed replies preserved both fields

The check verifies the table digests and recomputes the selected counts or means. It does not rerun the original experiment.
