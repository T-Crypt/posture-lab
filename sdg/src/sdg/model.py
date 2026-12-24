"""Security Environment IR (posture/v0), sdg's independent implementation.

Same contract as scme's model (schema/security-environment.schema.json at the
repo root), implemented separately so the two tracks stay independent
(docs/adr/0001-two-independent-tracks.md). Validation here is structural;
kind semantics are checked by sdg.evaluate at evaluation time.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

API_VERSION = "posture/v0"
ENVIRONMENT_KIND = "SecurityEnvironment"


class DriftError(ValueError):
    """Raised when an environment document is malformed or inconsistent."""


@dataclass
class Principal:
    id: str
    type: str = "user"
    groups: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Principal:
        return cls(id=_req_str(data, "id", "principal"), type=data.get("type", "user"),
                   groups=list(data.get("groups", [])))


@dataclass
class Resource:
    id: str
    type: str = "management_plane"
    protection: str = "required"
    admin_groups: list[str] = field(default_factory=list)
    backup_of: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Resource:
        return cls(id=_req_str(data, "id", "resource"), type=data.get("type", "management_plane"),
                   protection=data.get("protection", "required"),
                   admin_groups=list(data.get("admin_groups", [])),
                   backup_of=data.get("backup_of"))


@dataclass
class Control:
    id: str
    control_class: str
    kind: str
    state: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Control:
        return cls(id=_req_str(data, "id", "control"),
                   control_class=_req_str(data, "class", "control"),
                   kind=_req_str(data, "kind", "control"),
                   state=copy.deepcopy(dict(data.get("state", {}))))


@dataclass
class Edge:
    id: str
    from_: str
    to: str
    via: str
    requires: list[str] = field(default_factory=list)
    workload: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any], index: int) -> Edge:
        return cls(id=str(data.get("id") or f"edge-{index}"),
                   from_=_req_str(data, "from", f"edge {index}"),
                   to=_req_str(data, "to", f"edge {index}"),
                   via=_req_str(data, "via", f"edge {index}"),
                   requires=list(data.get("requires", [])),
                   workload=data.get("workload"))


@dataclass
class SecurityEnvironment:
    meta: dict[str, str]
    principals: list[Principal] = field(default_factory=list)
    resources: list[Resource] = field(default_factory=list)
    controls: list[Control] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SecurityEnvironment:
        if data.get("apiVersion") != API_VERSION:
            raise DriftError(f"apiVersion must be {API_VERSION!r}, got {data.get('apiVersion')!r}")
        if data.get("kind") != ENVIRONMENT_KIND:
            raise DriftError(f"kind must be {ENVIRONMENT_KIND!r}, got {data.get('kind')!r}")
        meta = dict(data.get("meta", {}))
        if not meta.get("name"):
            raise DriftError("meta.name is required")
        env = cls(
            meta=meta,
            principals=[Principal.from_dict(p) for p in data.get("principals", [])],
            resources=[Resource.from_dict(r) for r in data.get("resources", [])],
            controls=[Control.from_dict(c) for c in data.get("controls", [])],
            edges=[Edge.from_dict(e, i) for i, e in enumerate(data.get("edges", []))],
        )
        env._validate()
        return env

    @classmethod
    def load(cls, path: str | Path) -> SecurityEnvironment:
        text = Path(path).read_text(encoding="utf-8")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise DriftError(f"{path}: invalid JSON: {exc}") from exc
        return cls.from_dict(data)

    def _validate(self) -> None:
        _unique([p.id for p in self.principals], "principal")
        _unique([r.id for r in self.resources], "resource")
        _unique([c.id for c in self.controls], "control")
        node_ids = {p.id for p in self.principals} | {r.id for r in self.resources}
        control_ids = {c.id for c in self.controls}
        for edge in self.edges:
            if edge.from_ not in node_ids or edge.to not in node_ids:
                raise DriftError(f"edge {edge.id!r}: endpoints must exist in the environment")
            for cid in edge.requires:
                if cid not in control_ids:
                    raise DriftError(f"edge {edge.id!r}: unknown required control {cid!r}")
        resource_ids = {r.id for r in self.resources}
        for resource in self.resources:
            if resource.backup_of is not None and resource.backup_of not in resource_ids:
                raise DriftError(
                    f"resource {resource.id!r}: unknown backup_of {resource.backup_of!r}"
                )

    def validate(self) -> None:
        """Public structural validation; call after applying events."""
        self._validate()

    def to_dict(self) -> dict[str, Any]:
        return {
            "apiVersion": API_VERSION,
            "kind": ENVIRONMENT_KIND,
            "meta": dict(self.meta),
            "principals": [{"id": p.id, "type": p.type, "groups": list(p.groups)} for p in self.principals],
            "resources": [{"id": r.id, "type": r.type, "protection": r.protection,
                           "admin_groups": list(r.admin_groups), "backup_of": r.backup_of} for r in self.resources],
            "controls": [{"id": c.id, "class": c.control_class, "kind": c.kind,
                          "state": copy.deepcopy(c.state)} for c in self.controls],
            "edges": [{"id": e.id, "from": e.from_, "to": e.to, "via": e.via,
                       "requires": list(e.requires), "workload": e.workload} for e in self.edges],
        }

    def clone(self) -> SecurityEnvironment:
        return copy.deepcopy(self)

    def principal(self, pid: str) -> Principal | None:
        return next((p for p in self.principals if p.id == pid), None)

    def control(self, cid: str) -> Control | None:
        return next((c for c in self.controls if c.id == cid), None)

    def edge(self, eid: str) -> Edge | None:
        return next((e for e in self.edges if e.id == eid), None)


def _req_str(data: dict[str, Any], key: str, context: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value:
        raise DriftError(f"{context}: required string field {key!r} missing")
    return value


def _unique(ids: list[str], what: str) -> None:
    seen: set[str] = set()
    for item in ids:
        if item in seen:
            raise DriftError(f"duplicate {what} id {item!r}")
        seen.add(item)