"""Input loading: JSON by default; YAML when the path ends in .yaml or .yml.

The core stays stdlib-only (adr/0003). YAML is an optional extension: the
loader imports pyyaml only when it parses a ``.yaml``/``.yml`` file, and only
if pyyaml is installed (adr/0009). JSON always works with no dependency, so a
checkout with no third-party packages parses every ``.json`` input as before.

Dispatch is on the file suffix, not on content: ``load_document`` parses a
``.json`` file (or any suffix that is not YAML) with the stdlib ``json``
module, and a YAML suffix with ``yaml.safe_load``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

YAML_SUFFIXES = frozenset({".yaml", ".yml"})


class InputError(ValueError):
    """A document could not be read or parsed."""


def load_document(path: str | Path) -> Any:
    """Parse a JSON or YAML document from ``path``, dispatching on the suffix.

    Raises InputError with the path in the message when the file is missing,
    is not valid for its suffix, or is YAML and pyyaml is not installed.
    """
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise InputError(f"{p}: cannot read input: {exc}") from exc

    if p.suffix.lower() in YAML_SUFFIXES:
        return _load_yaml(p, text)
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise InputError(f"{p}: invalid JSON: {exc}") from exc


def _load_yaml(p: Path, text: str) -> Any:
    try:
        import yaml
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise InputError(
            f"{p}: YAML input needs pyyaml; install it (pip install pyyaml) "
            f"or convert the file to .json"
        ) from exc
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise InputError(f"{p}: invalid YAML: {exc}") from exc