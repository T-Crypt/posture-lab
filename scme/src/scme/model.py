"""Security Environment IR (posture/v0).

Normalized, provider-agnostic security state. The JSON contract is
schema/security-environment.schema.json at the repo root; scme and sdg each
implement it independently (docs/adr/0001-two-independent-tracks.md).
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

API_VERSION = "posture/v0"
ENVIRONMENT_KIND = "SecurityEnvironment"

CONTROL_CLASSES = ("identity", "endpoint", "network", "cloud_permission", "workflow", "recovery")
PRINCIPAL_TYPES = ("user", "service", "device", "group")
RESOURCE_TYPES = ("management_plane", "data", "backup", "network", "application")
PROTECTION_LEVELS = ("required", "optional")


class ModelError(ValueError):
    """Raised when an environment document is malformed or internally inconsistent."""


@dataclass
class Principal:
    id: str
    type: str = "user"
    groups: list[str] = field(default_factory=list)
    permissions: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Principal:
        pid = _req_str(data, "id", "principal")
        ptype = data.get("type", "user")
        if ptype not in PRINCIPAL_TYPES:
            raise ModelError(f"principal {pid!r}: unknown type {ptype!r}")
        return cls(
            id=pid,
            type=ptype,
            groups=list(data.get("groups", [])),
            permissions=list(data.get("permissions", [])),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type,
            "groups": list(self.groups),
            "permissions": list(self.permissions),
        }


@dataclass
class Resource:
    id: str
    type: str
    protection: str = "required"
    admin_groups: list[str] = field(default_factory=list)
    backup_of: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Resource:
        rid = _req_str(data, "id", "resource")
        rtype = data.get("type", "management_plane")
        if rtype not in RESOURCE_TYPES:
            raise ModelError(f"resource {rid!r}: unknown type {rtype!r}")
        protection = data.get("protection", "required")
        if protection not in PROTECTION_LEVELS:
            raise ModelError(f"resource {rid!r}: unknown protection {protection!r}")
        return cls(
            id=rid,
            type=rtype,
            protection=protection,
            admin_groups=list(data.get("admin_groups", [])),
            backup_of=data.get("backup_of"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type,
            "protection": self.protection,
            "admin_groups": list(self.admin_groups),
            "backup_of": self.backup_of,
        }


@dataclass
class Control:
    id: str
    control_class: str
    kind: str
    state: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Control:
        cid = _req_str(data, "id", "control")
        cclass = _req_str(data, "class", "control")
        if cclass not in CONTROL_CLASSES:
            raise ModelError(f"control {cid!r}: unknown class {cclass!r}")
        return cls(
            id=cid,
            control_class=cclass,
            kind=_req_str(data, "kind", "control"),
            state=copy.deepcopy(dict(data.get("state", {}))),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "class": self.control_class,
            "kind": self.kind,
            "state": copy.deepcopy(self.state),
        }


@dataclass
class Edge:
    id: str
    from_: str
    to: str
    via: str
    requires: list[str] = field(default_factory=list)
    workload: str | None = None
    grants: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any], index: int) -> Edge:
        eid = data.get("id") or f"edge-{index}"
        return cls(
            id=str(eid),
            from_=_req_str(data, "from", f"edge {eid}"),
            to=_req_str(data, "to", f"edge {eid}"),
            via=_req_str(data, "via", f"edge {eid}"),
            requires=list(data.get("requires", [])),
            workload=data.get("workload"),
            grants=list(data.get("grants", [])),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "from": self.from_,
            "to": self.to,
            "via": self.via,
            "requires": list(self.requires),
            "workload": self.workload,
            "grants": list(self.grants),
        }


@dataclass
class SecurityEnvironment:
    meta: dict[str, str]
    principals: list[Principal] = field(default_factory=list)
    resources: list[Resource] = field(default_factory=list)
    controls: list[Control] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)

    # --- construction ---

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SecurityEnvironment:
        if data.get("apiVersion") != API_VERSION:
            raise ModelError(f"apiVersion must be {API_VERSION!r}, got {data.get('apiVersion')!r}")
        if data.get("kind") != ENVIRONMENT_KIND:
            raise ModelError(f"kind must be {ENVIRONMENT_KIND!r}, got {data.get('kind')!r}")
        meta = dict(data.get("meta", {}))
        if not meta.get("name"):
            raise ModelError("meta.name is required")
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
            raise ModelError(f"{path}: invalid JSON: {exc}") from exc
        return cls.from_dict(data)

    def _validate(self) -> None:
        _unique([p.id for p in self.principals], "principal")
        _unique([r.id for r in self.resources], "resource")
        _unique([c.id for c in self.controls], "control")
        _unique([e.id for e in self.edges], "edge")
        node_ids = {p.id for p in self.principals} | {r.id for r in self.resources}
        control_ids = {c.id for c in self.controls}
        for edge in self.edges:
            if edge.from_ not in node_ids:
                raise ModelError(f"edge {edge.id!r}: unknown source {edge.from_!r}")
            if edge.to not in node_ids:
                raise ModelError(f"edge {edge.id!r}: unknown target {edge.to!r}")
            for cid in edge.requires:
                if cid not in control_ids:
                    raise ModelError(f"edge {edge.id!r}: unknown required control {cid!r}")
        resource_ids = {r.id for r in self.resources}
        for resource in self.resources:
            if resource.backup_of is not None and resource.backup_of not in resource_ids:
                raise ModelError(
                    f"resource {resource.id!r}: unknown backup_of {resource.backup_of!r}"
                )

    def validate(self) -> None:
        """Public structural validation; call after mutating an environment."""
        self._validate()

    # --- serialization ---

    def to_dict(self) -> dict[str, Any]:
        return {
            "apiVersion": API_VERSION,
            "kind": ENVIRONMENT_KIND,
            "meta": dict(self.meta),
            "principals": [p.to_dict() for p in self.principals],
            "resources": [r.to_dict() for r in self.resources],
            "controls": [c.to_dict() for c in self.controls],
            "edges": [e.to_dict() for e in self.edges],
        }

    def dump(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")

    # --- operations ---

    def clone(self) -> SecurityEnvironment:
        return copy.deepcopy(self)

    def principal(self, pid: str) -> Principal | None:
        return next((p for p in self.principals if p.id == pid), None)

    def resource(self, rid: str) -> Resource | None:
        return next((r for r in self.resources if r.id == rid), None)

    def control(self, cid: str) -> Control | None:
        return next((c for c in self.controls if c.id == cid), None)

    def edge(self, eid: str) -> Edge | None:
        return next((e for e in self.edges if e.id == eid), None)


def _req_str(data: dict[str, Any], key: str, context: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value:
        raise ModelError(f"{context}: required string field {key!r} missing")
    return value


def _unique(ids: list[str], what: str) -> None:
    seen: set[str] = set()
    for item in ids:
        if item in seen:
            raise ModelError(f"duplicate {what} id {item!r}")
        seen.add(item)