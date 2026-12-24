"""Entry point pack discovery (roadmap scme #4, adr/0010)."""

from __future__ import annotations

from importlib import metadata

import pytest

from scme.modules import EFFECTIVE_FOR, MUTATION_OPS, RegistryError, discover_packs

PACK_SOURCE = """
from scme.modules import register_kind, register_op


@register_kind("demo_pack_kind")
def demo_effective(state, principal, edge):
    return bool(state.get("on"))


@register_op("demo_op")
def demo_op(state, args, control):
    return {**state, "on": False}
"""


@pytest.fixture
def demo_pack(tmp_path, monkeypatch):
    (tmp_path / "demo_pack.py").write_text(PACK_SOURCE)
    monkeypatch.syspath_prepend(str(tmp_path))
    entry = metadata.EntryPoint(name="demo", value="demo_pack", group="scme.packs")
    monkeypatch.setattr(metadata, "entry_points", lambda **kwargs: [entry])
    yield entry
    EFFECTIVE_FOR.pop("demo_pack_kind", None)
    MUTATION_OPS.pop("demo_op", None)


def test_discovery_loads_a_published_pack(demo_pack):
    assert discover_packs() == ["demo"]
    assert "demo_pack_kind" in EFFECTIVE_FOR
    assert "demo_op" in MUTATION_OPS


def test_discovery_is_safe_to_repeat(demo_pack):
    discover_packs()
    assert discover_packs() == ["demo"]


def test_a_broken_pack_names_itself(monkeypatch):
    entry = metadata.EntryPoint(name="broken", value="no_such_pack_module", group="scme.packs")
    monkeypatch.setattr(metadata, "entry_points", lambda **kwargs: [entry])
    with pytest.raises(RegistryError) as excinfo:
        discover_packs()
    assert "broken" in str(excinfo.value)


def test_no_packs_without_entry_points(monkeypatch):
    monkeypatch.setattr(metadata, "entry_points", lambda **kwargs: [])
    assert discover_packs() == []