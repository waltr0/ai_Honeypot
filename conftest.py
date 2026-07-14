"""Test bootstrap.

Make the ``src/`` layout importable when running ``pytest`` directly from a fresh
checkout (before ``pip install -e .``). After an editable/regular install this is
a harmless no-op because ``grounded_deception`` is already on the path.
"""
import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parent / "src"
if _SRC.is_dir() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))
