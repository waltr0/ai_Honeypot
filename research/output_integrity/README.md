# Output integrity study

This directory contains the measurements for the Grounded Deception study of repeatability and data integrity. The measured source is [revision 5ed4c84](https://github.com/waltr0/ai_Honeypot/tree/5ed4c84c62681a6739c623721087780a2a37f093). No change to the prototype is needed. The test passes file content through its original response logic. It never starts a shell, a model service, a network listener or a virtual machine.

## Reproduction

Use Python 3.10 or newer with assertions enabled. The recorded run used CPython 3.12.14. Run these commands **inside this directory of the repository** so that the script can import the local source. Only the Python standard library is needed.

Download the original [Python 3.12.8 archive](https://www.python.org/ftp/python/3.12.8/Python-3.12.8.tar.xz) and [Git 2.47.1 archive](https://www.kernel.org/pub/software/scm/git/git-2.47.1.tar.xz) into a directory called `archives` under this directory. Leave both compressed. The script checks the two SHA256 values in audit.py. It treats the archives as data and never extracts their paths to disk.

```
python audit.py --archives archives --out reproduced
python verify.py reproduced archives
```

To run just the constructed examples and scorer checks, use `python audit.py --out examples`. The full verifier expects both corpora. For the complete run, compare the three files in reproduced with the corresponding files in data. Newline translation by a Git client may change byte comparisons on Windows. The verifier checks the parsed records.

## Data dictionary

* [records.csv](data/records.csv) contains one row per input. The group and record fields form the key. For each of four strings in the order in audit.py, the same pair identifier joins a literal with its letter case control in four layouts. Public document paths are relative to the documentation directory. All regular, nonblank UTF8 files ending in .rst under Python Doc and .txt under Git Documentation were included recursively. No public document text is redistributed.
* bytes_in and bytes_out count UTF8 bytes. The source and display digests are computed independently on stored and returned bytes. The reported digest comes from the response to a separate digest request on the same object. exact and equal_size compare the first reply with the original. exact_repeat compares both replies exactly. stable uses the existing normalized repeat rule. The last four columns count occurrences in the original. Binary fields use 1 for true.
* [scorer.csv](data/scorer.csv) contains six constructed response pairs for each of eleven functional probe definitions. The same strings are reused across definitions. These are unit tests of the comparison rule, never captured sessions or a rerun of the historical benchmark. exact compares supplied strings before trimming. accepted is the original scorer decision.
* [summary.json](data/summary.json) aggregates the two tables. Tests with zero accepted pairs are omitted from the sparse scorer_acceptances object. [verify.py](verify.py) recomputes document hashes using an independent byte substitution rule, checks totals and scorer decisions, and imports no prototype code.

## Findings and scope

All 1,396 public documents produced repeatable replies. Replies for six of 503 Python documents changed during presentation. Four kept the same byte count. None of the 893 Git files in this sample contained a configured literal. All 16 designed literal cases changed and all 16 case controls were preserved. In every changed reply, the separately reported digest still described the stored bytes.

These are counts for specific source releases and one persona. They do not estimate the prevalence of errors in traffic, user behavior, containment or detection. The local adapter returns fixed input bytes and the associated SHA256 value. The classification and presentation logic are the original prototype. The source archives retain their respective licenses.
