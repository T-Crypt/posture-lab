"""Root test bootstrap: bind the real scme/sdg packages before pytest runs.

Two things would otherwise break a combined run of both suites:

1. The repo-level scme/ and sdg/ directories have no __init__.py, so pytest's
   importlib machinery synthesizes namespace packages named "scme" and "sdg"
   rooted at those directories when it imports scme/conftest.py and
   sdg/conftest.py. A _NamespacePath never picks up the real packages under
   */src (they have __init__.py), so "import scme.model" inside tests would
   fail.
2. Importing the real packages here, with */src on sys.path, puts the real
   modules in sys.modules first; pytest then reuses them as parents instead
   of synthesizing namespaces.

The per-package conftest.py files do the same for single-package runs.
"""

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent
for _pkg in ("scme", "sdg"):
    _src = _ROOT / _pkg / "src"
    if _src.is_dir() and str(_src) not in sys.path:
        sys.path.insert(0, str(_src))

import scme  # noqa: F401  (bind real packages before pytest synthesizes namespaces)
import sdg  # noqa: F401