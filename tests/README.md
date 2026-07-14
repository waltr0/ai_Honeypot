# Tests

Run the whole suite with pytest (from the repo root):

    make test
    # or, equivalently:
    python -m pytest

The root `conftest.py` puts `src/` on the path, so the suite runs from a fresh
checkout without an install; after `pip install -e .` it works the same way.

Individual files:

    python -m pytest tests/test_reconciler.py -q

Note: `test_agent`, `test_backend`, and one `test_benchmark` probe exercise real
Linux execution (`/bin/sh`, `gcc`) and only pass on a POSIX host with a C
toolchain; on Windows they are skipped-by-failure, which is expected.
