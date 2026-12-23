"""Plugin surface: registries for control kinds and mutation operations.

A pack is a module that registers kinds and ops at import time. The core pack
lives in scme.modules.core and is imported at the bottom of this file. To add
a pack: write a module that calls register_kind / register_op, then import it
here (entry-point based loading is roadmap, docs/roadmap.md).

Semantics contract: docs/architecture.md. Cross-track alignment: the
conformance cases in schema/conformance/, executed by both test suites.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from scme.model import Control, Edge, Principal

EffectiveFn = Callable[[dict[str, Any], Principal, Edge], bool]
OpFn = Callable[[dict[str, Any], dict[str, Any], Control], dict[str, Any]]


class RegistryError(ValueError):
    """Raised for unknown kinds, unknown ops, or duplicate registrations."""


EFFECTIVE_FOR: dict[str, EffectiveFn] = {}
MUTATION_OPS: dict[str, OpFn] = {}


def register_kind(name: str):
    def decorate(fn: EffectiveFn) -> EffectiveFn:
        if name in EFFECTIVE_FOR:
            raise RegistryError(f"control kind already registered: {name!r}")
        EFFECTIVE_FOR[name] = fn
        return fn

    return decorate


def register_op(name: str):
    def decorate(fn: OpFn) -> OpFn:
        if name in MUTATION_OPS:
            raise RegistryError(f"mutation op already registered: {name!r}")
        MUTATION_OPS[name] = fn
        return fn

    return decorate


from scme.modules import core  # noqa: F401  (core pack registers itself)