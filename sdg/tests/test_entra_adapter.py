"""Microsoft Entra audit adapter: mapping, fallbacks, passthrough, end to end.

Fixture entries mirror the official Microsoft Graph sample for "Add member to
group" (group and member as separate targetResources, capitalized "Type"
key); see sdg/src/sdg/adapters/entra.py for the verified schema sources.
"""

import json
from pathlib import Path

import pytest

from sdg.adapters.entra import AdapterError, adapt_entries, adapt_export, load_export
from sdg.cli import main
from sdg.events import load_jsonl
from sdg.model import SecurityEnvironment
from sdg.replay import replay

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
EXPORT = EXAMPLES / "entra-export.json"
LAB_ENV = EXAMPLES / "entra-lab.env.json"


def lab_baseline() -> SecurityEnvironment:
    return SecurityEnvironment.load(LAB_ENV)


def base_entry(**overrides) -> dict:
    entry = {
        "id": "e1",
        "category": "GroupManagement",
        "result": "success",
        "activityDisplayName": "Add member to group",
        "activityDateTime": "2026-12-01T10:00:00Z",
        "loggedByService": "Core Directory",
        "initiatedBy": {
            "user": {
                "id": "u-admin",
                "displayName": "Admin",
                "userPrincipalName": "admin@contoso.com",
                "ipAddress": "10.0.0.1",
            },
            "app": None,
        },
        "targetResources": [],
        "additionalDetails": [],
    }
    entry.update(overrides)
    return entry


def group_target(gid):
    return {"id": gid, "displayName": gid, "Type": "Group", "modifiedProperties": []}


def user_target(uid, upn):
    return {"id": uid, "displayName": None, "Type": "User", "modifiedProperties": [],
            "userPrincipalName": upn}


def policy_target(pid):
    return {"id": pid, "displayName": pid, "Type": "Policy", "modifiedProperties": []}


def policy_json(pid, state):
    return json.dumps({"id": pid, "displayName": pid, "state": state,
                       "grantControls": {"builtInControls": ["mfa"], "operator": "OR"}})


# --- export loading ---


def test_load_graph_wrapper(tmp_path):
    entries = load_export(EXPORT)
    assert len(entries) == 8
    assert entries[0]["id"] == "ent-0001"


def test_load_jsonl(tmp_path):
    path = tmp_path / "entries.jsonl"
    path.write_text(json.dumps(base_entry()) + "\n" + json.dumps(base_entry(id="e2")) + "\n")
    entries = load_export(path)
    assert len(entries) == 2


def test_load_empty_raises(tmp_path):
    path = tmp_path / "empty.json"
    path.write_text(json.dumps({"value": []}))
    with pytest.raises(AdapterError, match="no audit entries"):
        load_export(path)


# --- group membership mapping ---


def test_group_membership_maps_to_principal_event():
    entry = base_entry(targetResources=[group_target("g-contractors"), user_target("u-intern", "i@x.com")])
    result = adapt_entries([entry])
    assert result.stats["mapped_group_membership"] == 1
    event = result.events[0]
    assert event.target == "principal:u-intern"
    assert event.operation == "add_group"
    assert event.state_after == {"group": "g-contractors"}
    assert event.actor == "admin@contoso.com"
    assert event.source == "entra-audit"


def test_member_resolution_falls_back_to_additional_details():
    entry = base_entry(
        targetResources=[group_target("g1")],
        additionalDetails=[{"key": "Member", "value": "11111111-2222-3333-4444-555555555555"}],
    )
    result = adapt_entries([entry])
    assert result.events[0].target == "principal:11111111-2222-3333-4444-555555555555"


def test_member_not_identified_becomes_passthrough():
    entry = base_entry(targetResources=[group_target("g1")])
    result = adapt_entries([entry])
    assert result.stats["passthrough_member_not_identified"] == 1
    event = result.events[0]
    assert event.target.startswith("audit:")
    assert event.operation == "record"
    assert "member not identified" in event.note


def test_member_resolution_accepts_device_targets():
    # Real tenant verified 2026-12-23: device members appear as Device-typed
    # targetResources next to the Group target.
    device_target = {"id": "dev-1", "displayName": None, "Type": "Device",
                     "modifiedProperties": []}
    entry = base_entry(targetResources=[group_target("g1"), device_target])
    result = adapt_entries([entry])
    assert result.events[0].target == "principal:dev-1"


def test_remove_member_maps_to_remove_group():
    entry = base_entry(activityDisplayName="Remove member from group",
                       targetResources=[group_target("g1"), user_target("u1", "u@x.com")])
    event = adapt_entries([entry]).events[0]
    assert event.operation == "remove_group"


def test_owner_activity_noted():
    entry = base_entry(activityDisplayName="Add owner to group",
                       targetResources=[group_target("g1"), user_target("u1", "u@x.com")])
    event = adapt_entries([entry]).events[0]
    assert event.operation == "add_group"
    assert event.note == "Add owner to group (owner)"


# --- Conditional Access mapping ---


def test_ca_update_from_full_policy_json():
    entry = base_entry(
        activityDisplayName="Update Conditional Access policy",
        category="Policy",
        targetResources=[policy_target("p-ca1")],
    )
    entry["targetResources"][0]["modifiedProperties"] = [
        {"displayName": "Policy", "oldValue": policy_json("p-ca1", "enabled"),
         "newValue": policy_json("p-ca1", "disabled")}
    ]
    result = adapt_entries([entry])
    assert result.stats["mapped_ca_control"] == 1
    event = result.events[0]
    assert event.target == "control:ca-policy-p-ca1"
    assert event.operation == "update"
    assert event.state_after == {"active": False}
    assert event.state_before == {"active": True}


def test_ca_flat_state_pair():
    entry = base_entry(
        activityDisplayName="Update Conditional Access policy",
        category="Policy",
        targetResources=[policy_target("p-ca9")],
    )
    entry["targetResources"][0]["modifiedProperties"] = [
        {"displayName": "state", "oldValue": "disabled", "newValue": "enabled"}
    ]
    event = adapt_entries([entry]).events[0]
    assert event.target == "control:ca-policy-p-ca9"
    assert event.state_after == {"active": True}


def test_ca_create_wraps_policy_active_state():
    entry = base_entry(
        activityDisplayName="Add Conditional Access policy",
        category="Policy",
        targetResources=[policy_target("p-ca2")],
    )
    entry["targetResources"][0]["modifiedProperties"] = [
        {"displayName": "Policy", "oldValue": None, "newValue": policy_json("p-ca2", "enabled")}
    ]
    event = adapt_entries([entry]).events[0]
    assert event.operation == "create"
    assert event.state_after == {
        "class": "identity",
        "kind": "policy_active",
        "state": {"active": True},
    }


def test_ca_update_without_state_passthrough():
    entry = base_entry(
        activityDisplayName="Update Conditional Access policy",
        category="Policy",
        targetResources=[policy_target("p-ca1")],
    )
    result = adapt_entries([entry])
    assert result.stats["passthrough_ca_state_not_derivable"] == 1
    assert result.events[0].operation == "record"


def test_ca_activity_matching_is_case_insensitive():
    # Real tenants verified 2026-12-23 emit lowercase "conditional access
    # policy" where the docs catalog capitalizes it. Both must map.
    entry = base_entry(
        activityDisplayName="Update conditional access policy",
        category="Policy",
        targetResources=[policy_target("p-ca1")],
    )
    entry["targetResources"][0]["modifiedProperties"] = [
        {"displayName": "Policy", "oldValue": policy_json("p-ca1", "enabled"),
         "newValue": policy_json("p-ca1", "disabled")}
    ]
    result = adapt_entries([entry])
    assert result.stats["mapped_ca_control"] == 1
    event = result.events[0]
    assert event.target == "control:ca-policy-p-ca1"
    assert event.state_after == {"active": False}


def test_ca_add_lowercase_maps_to_create():
    entry = base_entry(
        activityDisplayName="Add conditional access policy",
        category="Policy",
        targetResources=[policy_target("p-ca3")],
    )
    entry["targetResources"][0]["modifiedProperties"] = [
        {"displayName": "Policy", "oldValue": None, "newValue": policy_json("p-ca3", "enabled")}
    ]
    event = adapt_entries([entry]).events[0]
    assert event.operation == "create"


def test_ca_delete_without_baseline_maps():
    entry = base_entry(
        activityDisplayName="Delete Conditional Access policy",
        category="Policy",
        targetResources=[policy_target("p-ca2")],
    )
    event = adapt_entries([entry]).events[0]
    assert event.target == "control:ca-policy-p-ca2"
    assert event.operation == "delete"


# --- passthrough, failures, actors, timestamps ---


def test_unmapped_activity_passthrough():
    entry = base_entry(activityDisplayName="Update user", category="UserManagement")
    result = adapt_entries([entry])
    assert result.stats["passthrough_unmapped_activity"] == 1
    event = result.events[0]
    assert event.target.startswith("audit:")
    assert event.state_after["activity"] == "Update user"


def test_failed_entries_skipped():
    entry = base_entry(result="failure", resultReason="Group not found")
    result = adapt_entries([entry])
    assert result.events == []
    assert result.stats["skipped_failed"] == 1


def test_app_actor_fallback():
    entry = base_entry(
        initiatedBy={"user": None, "app": {"id": "a1", "displayName": "CA Sync", "appId": "ca-sync"}}
    )
    assert adapt_entries([entry]).events[0].actor == "CA Sync"


def test_null_user_fields_fall_back_to_id():
    entry = base_entry(
        initiatedBy={"user": {"id": "u-42", "displayName": None, "userPrincipalName": None}, "app": None}
    )
    assert adapt_entries([entry]).events[0].actor == "u-42"


def test_timestamp_offset_normalized():
    entry = base_entry(activityDateTime="2026-12-01T10:00:00+00:00")
    assert adapt_entries([entry]).events[0].ts == "2026-12-01T10:00:00Z"


# --- baseline awareness ---


def test_baseline_downgrades_update_to_create_for_unknown_control():
    entry = base_entry(
        activityDisplayName="Update Conditional Access policy",
        category="Policy",
        targetResources=[policy_target("p-new")],
    )
    entry["targetResources"][0]["modifiedProperties"] = [
        {"displayName": "state", "oldValue": "disabled", "newValue": "enabled"}
    ]
    result = adapt_entries([entry], baseline=lab_baseline())
    event = result.events[0]
    assert result.stats["downgraded_update_to_create"] == 1
    assert event.operation == "create"
    assert "not present at this point" in event.note


def test_baseline_downgrades_create_to_update_for_known_control():
    entry = base_entry(
        activityDisplayName="Add Conditional Access policy",
        category="Policy",
        targetResources=[policy_target("p-ca1")],
    )
    entry["targetResources"][0]["modifiedProperties"] = [
        {"displayName": "Policy", "oldValue": None, "newValue": policy_json("p-ca1", "enabled")}
    ]
    result = adapt_entries([entry], baseline=lab_baseline())
    event = result.events[0]
    assert result.stats["downgraded_create_to_update"] == 1
    assert event.operation == "update"


def test_delete_then_update_within_export_becomes_create():
    # The simulation must follow in-history deletes: after deleting a policy
    # that the baseline has, a later update of it must be emitted as create,
    # or replay would fail with "control does not exist".
    delete_entry = base_entry(
        id="del-1",
        activityDateTime="2026-12-01T00:00:00Z",
        activityDisplayName="Delete Conditional Access policy",
        category="Policy",
        targetResources=[policy_target("p-ca1")],
    )
    update_entry = base_entry(
        id="upd-1",
        activityDateTime="2026-12-02T00:00:00Z",
        activityDisplayName="Update Conditional Access policy",
        category="Policy",
        targetResources=[policy_target("p-ca1")],
    )
    update_entry["targetResources"][0]["modifiedProperties"] = [
        {"displayName": "state", "oldValue": "disabled", "newValue": "enabled"}
    ]
    result = adapt_entries([delete_entry, update_entry], baseline=lab_baseline())
    assert [e.operation for e in result.events] == ["delete", "create"]


def test_baseline_rejects_unknown_principal():
    entry = base_entry(targetResources=[group_target("g1"), user_target("ghost", "g@x.com")])
    result = adapt_entries([entry], baseline=lab_baseline())
    assert result.stats["passthrough_principal_not_in_baseline"] == 1
    assert result.events[0].operation == "record"


# --- end to end ---


def test_fixture_replays_against_lab_env(tmp_path):
    result = adapt_export(EXPORT, baseline=lab_baseline())
    # 8 entries: 1 failed skip; the other 7 become events (2 passthrough, 5 mapped).
    assert result.stats["total_entries"] == 8
    assert result.stats["skipped_failed"] == 1
    assert len(result.events) == 7

    events_path = tmp_path / "events.jsonl"
    events_path.write_text(
        "\n".join(json.dumps(_as_dict(e)) for e in result.events) + "\n", encoding="utf-8"
    )
    versions = replay(lab_baseline(), load_jsonl(events_path))
    assert len(versions) == 8
    assert not versions[0].broken
    first_break = next(v for v in versions[1:] if v.broken)
    assert first_break.event.id == "ent-0003"  # CA policy disabled
    assert first_break.violations[0]["principal"] == "u-intern"
    assert first_break.violations[0]["resource"] == "mgmt-portal"


def test_fixture_stats_shape():
    result = adapt_export(EXPORT, baseline=lab_baseline())
    stats = result.stats
    assert stats["mapped_group_membership"] == 1
    assert stats["mapped_ca_control"] == 3  # ent-0003 update, ent-0007 create, ent-0008 delete
    assert stats["downgraded_create_to_update"] == 1  # ent-0001
    assert stats["passthrough"] == 2  # ent-0004 unmapped, ent-0006 no member


# --- CLI ---


def test_cli_entra_import_writes_events_and_summary(capsys, tmp_path):
    out = tmp_path / "events.jsonl"
    code = main(["entra-import", "--input", str(EXPORT), "--baseline", str(LAB_ENV),
                 "--out", str(out), "--json"])
    assert code == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["total_entries"] == 8
    assert summary["wrote"].startswith(f"wrote: {out}")
    events = load_jsonl(out)
    assert len(events) == 7
    assert events[0].target == "control:ca-policy-p-ca1"


def test_cli_entra_import_stdout_mode(capsys, tmp_path):
    code = main(["entra-import", "--input", str(EXPORT)])
    assert code == 0
    captured = capsys.readouterr()
    lines = [line for line in captured.out.splitlines() if line.strip()]
    assert len(lines) == 7  # no baseline: ent-0001 stays a create; everything else maps
    assert "entries: 8" in captured.err


def test_cli_missing_input_exits_two(capsys):
    code = main(["entra-import", "--input", str(EXAMPLES / "nope.json")])
    assert code == 2
    assert "error:" in capsys.readouterr().err


def _as_dict(event):
    out = {
        "id": event.id,
        "ts": event.ts,
        "actor": event.actor,
        "source": event.source,
        "target": event.target,
        "operation": event.operation,
    }
    if event.state_after is not None:
        out["state_after"] = event.state_after
    if event.state_before is not None:
        out["state_before"] = event.state_before
    if event.note:
        out["note"] = event.note
    return out