"""Pluggable posture invariants (roadmap scme #2)."""

import json
from pathlib import Path

import pytest

from scme.cli import main
from scme.invariants import INVARIANTS, Finding, check_invariants, report_invariants
from scme.model import Control, Edge, Principal, Resource, SecurityEnvironment
from scme.modules import RegistryError

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
FIXTURE = EXAMPLES / "invariants.env.json"


def _fixture() -> SecurityEnvironment:
    return SecurityEnvironment.load(FIXTURE)


def _by_invariant(findings: list[Finding]) -> dict[str, list[Finding]]:
    out: dict[str, list[Finding]] = {}
    for f in findings:
        out.setdefault(f.invariant, []).append(f)
    return out


# --- integration against the fixture ---


def test_fixture_registers_all_invariants():
    assert sorted(INVARIANTS) == [
        "admin_reachability",
        "least_privilege",
        "protected_resources",
        "recovery_independence",
        "separation_of_duties",
    ]


def test_fixture_protected_resources_findings():
    findings = _by_invariant(check_invariants(_fixture(), names=["protected_resources"]))
    pairs = {(f.principal, f.resource) for f in findings["protected_resources"]}
    assert pairs == {("bob", "prod-db"), ("carol", "prod-db")}


def test_fixture_admin_reachability_lockout():
    findings = check_invariants(_fixture(), names=["admin_reachability"])
    assert [f.resource for f in findings] == ["backup-vault"]
    assert "lockout" in findings[0].detail


def test_fixture_separation_of_duties():
    findings = check_invariants(_fixture(), names=["separation_of_duties"])
    assert len(findings) == 1
    assert findings[0].principal == "carol"
    assert findings[0].resource == "prod-db"
    # The approval path uses the workflow-gated edge; the execution path does not.
    assert findings[0].extra["approval_path"] == ["e-carol-approve"]
    assert findings[0].extra["execution_path"] == ["e-carol-apply"]


def test_fixture_least_privilege_stale_and_shadow():
    findings = check_invariants(_fixture(), names=["least_privilege"])
    by_kind = {f.extra["kind"]: f for f in findings}
    assert set(by_kind) == {"stale", "shadow"}
    assert by_kind["stale"].principal == "bob"
    assert by_kind["stale"].extra["permission"] == "admin"
    assert by_kind["shadow"].principal == "bob"
    assert by_kind["shadow"].extra["permission"] == "superuser"


def test_fixture_report_counts():
    result = report_invariants(_fixture())
    # counts_by_invariant lists only invariants that produced findings; the
    # fixture declares no backup_of links, so recovery_independence is absent.
    assert result["counts_by_invariant"] == {
        "admin_reachability": 1,
        "least_privilege": 2,
        "protected_resources": 3,
        "separation_of_duties": 1,
    }
    assert result["ok"] is False


# --- negative / edge cases on minimal inline environments ---


def _env(**overrides):
    base = {
        "meta": {"name": "t", "provider": "generic"},
        "principals": [],
        "resources": [],
        "controls": [],
        "edges": [],
    }
    base.update(overrides)
    return SecurityEnvironment.from_dict(
        {
            "apiVersion": "posture/v0",
            "kind": "SecurityEnvironment",
            "meta": base["meta"],
            "principals": [p.to_dict() for p in base["principals"]],
            "resources": [r.to_dict() for r in base["resources"]],
            "controls": [c.to_dict() for c in base["controls"]],
            "edges": [e.to_dict() for e in base["edges"]],
        }
    )


def test_admin_reachability_satisfied_when_admin_can_reach():
    env = _env(
        principals=[Principal(id="root", groups=["ops"])],
        resources=[Resource(id="fw", type="network", protection="required", admin_groups=["ops"])],
        edges=[Edge(id="e", from_="root", to="fw", via="console", requires=[])],
    )
    assert check_invariants(env, names=["admin_reachability"]) == []


def test_admin_reachability_silent_without_admin_groups():
    # A required resource with no declared admins has nobody to lock out.
    env = _env(
        principals=[Principal(id="u", groups=[])],
        resources=[Resource(id="app", type="application", protection="required", admin_groups=[])],
    )
    assert check_invariants(env, names=["admin_reachability"]) == []


def test_admin_reachability_flags_empty_admin_group():
    env = _env(
        principals=[Principal(id="u", groups=[])],
        resources=[Resource(id="app", type="application", protection="required", admin_groups=["ghosts"])],
    )
    findings = check_invariants(env, names=["admin_reachability"])
    assert len(findings) == 1
    assert "no principal is a member" in findings[0].detail


def test_separation_of_duties_skips_admins():
    # An admin with both an approval and an execution path is not a violation.
    env = _env(
        principals=[Principal(id="root", groups=["ops"])],
        resources=[Resource(id="fw", type="network", protection="required", admin_groups=["ops"])],
        controls=[
            Control(id="wf", control_class="workflow", kind="policy_active", state={"active": False}),
            Control(id="id", control_class="identity", kind="policy_active", state={"active": False}),
        ],
        edges=[
            Edge(id="e-approve", from_="root", to="fw", via="approve", requires=["wf"]),
            Edge(id="e-exec", from_="root", to="fw", via="exec", requires=["id"]),
        ],
    )
    assert check_invariants(env, names=["separation_of_duties"]) == []


def test_separation_of_duties_clean_when_roles_disjoint():
    # Approver and executor are different principals: no overlap.
    env = _env(
        principals=[Principal(id="approver", groups=[]), Principal(id="executor", groups=[])],
        resources=[Resource(id="fw", type="network", protection="required", admin_groups=[])],
        controls=[
            Control(id="wf", control_class="workflow", kind="policy_active", state={"active": False}),
            Control(id="id", control_class="identity", kind="policy_active", state={"active": False}),
        ],
        edges=[
            Edge(id="e-approve", from_="approver", to="fw", via="approve", requires=["wf"]),
            Edge(id="e-exec", from_="executor", to="fw", via="exec", requires=["id"]),
        ],
    )
    assert check_invariants(env, names=["separation_of_duties"]) == []


def test_least_privilege_silent_without_declared_permissions():
    # No principal declares permissions, so there is nothing to audit even though
    # an edge grants one.
    env = _env(
        principals=[Principal(id="u", groups=[], permissions=[])],
        resources=[Resource(id="app", type="application", protection="optional")],
        edges=[Edge(id="e", from_="u", to="app", via="x", requires=[], grants=["read"])],
    )
    assert check_invariants(env, names=["least_privilege"]) == []


def test_least_privilege_clean_when_held_matches_reachable():
    env = _env(
        principals=[Principal(id="u", groups=[], permissions=["read"])],
        resources=[Resource(id="app", type="application", protection="optional")],
        edges=[Edge(id="e", from_="u", to="app", via="x", requires=[], grants=["read"])],
    )
    assert check_invariants(env, names=["least_privilege"]) == []


# --- recovery_independence (roadmap scme #2 remainder) ---


def test_recovery_independence_flags_shared_guard():
    # The recovery edge to the backup is guarded only by the control that also
    # guards the primary, so recovery depends entirely on the primary's controls.
    env = _env(
        principals=[Principal(id="admin", groups=["ops"]), Principal(id="svc", groups=[])],
        resources=[
            Resource(id="primary", type="data", protection="required", admin_groups=["ops"]),
            Resource(
                id="backup", type="backup", protection="required",
                admin_groups=["ops"], backup_of="primary",
            ),
        ],
        controls=[Control(id="fw", control_class="network", kind="firewall", state={"active": True})],
        edges=[
            Edge(id="e-primary", from_="admin", to="primary", via="smb", requires=["fw"]),
            Edge(id="e-recover", from_="svc", to="backup", via="restore", requires=["fw"]),
        ],
    )
    findings = check_invariants(env, names=["recovery_independence"])
    assert len(findings) == 1
    assert findings[0].resource == "backup"
    assert findings[0].extra["edge"] == "e-recover"
    assert findings[0].extra["primary"] == "primary"
    assert findings[0].extra["shared_controls"] == ["fw"]


def test_recovery_independence_clean_with_independent_guard():
    # The recovery edge has a backup-specific guard the primary does not use, so
    # recovery stays guarded even if the primary's controls are weakened.
    env = _env(
        principals=[Principal(id="admin", groups=["ops"]), Principal(id="svc", groups=[])],
        resources=[
            Resource(id="primary", type="data", protection="required", admin_groups=["ops"]),
            Resource(
                id="backup", type="backup", protection="required",
                admin_groups=["ops"], backup_of="primary",
            ),
        ],
        controls=[
            Control(id="fw", control_class="network", kind="firewall", state={"active": True}),
            Control(id="imm", control_class="recovery", kind="backup_immutability", state={"immutable": True}),
        ],
        edges=[
            Edge(id="e-primary", from_="admin", to="primary", via="smb", requires=["fw"]),
            Edge(id="e-recover", from_="svc", to="backup", via="restore", requires=["imm"]),
        ],
    )
    assert check_invariants(env, names=["recovery_independence"]) == []


def test_recovery_independence_silent_without_backup_links():
    # No resource declares backup_of, so there is nothing to audit.
    env = _env(
        principals=[Principal(id="admin", groups=["ops"])],
        resources=[Resource(id="primary", type="data", protection="required", admin_groups=["ops"])],
        edges=[Edge(id="e", from_="admin", to="primary", via="smb", requires=[])],
    )
    assert check_invariants(env, names=["recovery_independence"]) == []


# --- registry and CLI ---


def test_unknown_invariant_raises():
    with pytest.raises(RegistryError, match="unknown invariant"):
        check_invariants(_fixture(), names=["does_not_exist"])


def test_cli_invariants_exit_code_and_json(capsys):
    code = main(["invariants", str(FIXTURE), "--json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["counts_by_invariant"]["separation_of_duties"] == 1


def test_cli_invariants_single_selection(capsys):
    code = main(["invariants", str(FIXTURE), "--invariant", "admin_reachability", "--json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["invariants_run"] == ["admin_reachability"]
    assert all(f["invariant"] == "admin_reachability" for f in payload["findings"])