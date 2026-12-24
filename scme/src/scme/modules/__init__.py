"""Plugin surface: registries for control kinds and mutation operations.

A pack is a module that registers kinds and ops at import time. The core pack
lives in scme.modules.core and is imported at the bottom of this file. To add
a pack without editing this repo, publish it under the ``scme.packs`` entry
point group (adr/0010); discover_packs() imports those entry points at startup.
A pack is a module that calls register_kind / register_op (and the
principal/env equivalents) at import time.

Mutation targets come in three kinds (adr/0004): controls (state transforms),
principals (group membership), and the environment itself (reachability
edges). Each kind has its own op registry.

Semantics contract: docs/architecture.md. Cross-track alignment: the
conformance cases in schema/conformance/, executed by both test suites.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from scme.model import Control, Edge, Principal, SecurityEnvironment

EffectiveFn = Callable[[dict[str, Any], Principal, Edge], bool]
OpFn = Callable[[dict[str, Any], dict[str, Any], Control], dict[str, Any]]
PrincipalOpFn = Callable[[Principal, dict[str, Any]], None]
EnvOpFn = Callable[[SecurityEnvironment, str | None, dict[str, Any]], None]


class RegistryError(ValueError):
    """Raised for unknown kinds, unknown ops, or duplicate registrations."""


EFFECTIVE_FOR: dict[str, EffectiveFn] = {}
MUTATION_OPS: dict[str, OpFn] = {}
PRINCIPAL_OPS: dict[str, PrincipalOpFn] = {}
ENV_OPS: dict[str, EnvOpFn] = {}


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


def register_principal_op(name: str):
    def decorate(fn: PrincipalOpFn) -> PrincipalOpFn:
        if name in PRINCIPAL_OPS:
            raise RegistryError(f"principal op already registered: {name!r}")
        PRINCIPAL_OPS[name] = fn
        return fn

    return decorate


def register_env_op(name: str):
    def decorate(fn: EnvOpFn) -> EnvOpFn:
        if name in ENV_OPS:
            raise RegistryError(f"environment op already registered: {name!r}")
        ENV_OPS[name] = fn
        return fn

    return decorate


PACK_ENTRY_POINT_GROUP = "scme.packs"


def discover_packs() -> list[str]:
    """Import the packs published under the ``scme.packs`` entry point group.

    A pack registers its kinds and ops at import time, so loading an entry
    point is the whole handshake (adr/0010). Discovery uses stdlib
    importlib.metadata, keeping the core stdlib-only; a pack may depend on
    whatever it likes. Returns the loaded pack names. Calling it twice is
    safe: module imports are cached, so nothing re-registers.
    """
    from importlib import metadata

    loaded = []
    for entry in metadata.entry_points(group=PACK_ENTRY_POINT_GROUP):
        try:
            entry.load()
        except Exception as exc:
            raise RegistryError(f"pack {entry.name!r} failed to load: {exc}") from exc
        loaded.append(entry.name)
    return loaded


from scme.modules import core  # noqa: F401  (core pack registers itself)

discover_packs()