"""Control effectiveness: is a control actually guarding an edge for a principal?

The per-kind logic lives in the registered packs (scme.modules). This module
is the single dispatch point used by the evaluator.
"""

from __future__ import annotations

from scme.model import Control, Edge, Principal
from scme.modules import EFFECTIVE_FOR, RegistryError


def is_effective(control: Control, principal: Principal, edge: Edge) -> bool:
    """True when `control` actively guards `edge` for `principal`."""
    fn = EFFECTIVE_FOR.get(control.kind)
    if fn is None:
        raise RegistryError(
            f"unknown control kind {control.kind!r}; registered kinds: {sorted(EFFECTIVE_FOR)}"
        )
    return bool(fn(control.state, principal, edge))