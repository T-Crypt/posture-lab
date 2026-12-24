"""Microsoft Entra directory audit adapter (adr/0005).

Converts Microsoft Entra audit log exports into ChangeEvents. Input is either
a Microsoft Graph response object ({"value": [...]}) or JSONL with one audit
entry per line.

Schema sources, verified against live Microsoft Learn on 2026-12-23:

- directoryAudit resource (v1.0), last updated 2024-05-23:
  https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0
  Fields used: id, activityDateTime, activityDisplayName, category, result,
  resultReason, initiatedBy, loggedByService, targetResources,
  additionalDetails. The beta schema (updated 2026-10-23) keeps the same
  field names.
- targetResource resource, updated 2026-07-03:
  https://learn.microsoft.com/en-us/graph/api/resources/targetresource?view=graph-rest-1.0
  Fields used: id, displayName, type (example values Application, Group,
  ServicePrincipal, User), userPrincipalName, modifiedProperties.
- modifiedProperty resource, updated 2026-07-03:
  https://learn.microsoft.com/en-us/graph/api/resources/modifiedproperty?view=graph-rest-1.0
  Fields: displayName, oldValue, newValue.
- keyValue resource, updated 2026-07-03 (additionalDetails):
  https://learn.microsoft.com/en-us/graph/api/resources/keyvalue?view=graph-rest-1.0
- auditActivityInitiator resource, updated 2026-07-03:
  https://learn.microsoft.com/en-us/graph/api/resources/auditactivityinitiator?view=graph-rest-1.0
- Activity catalog (current):
  https://learn.microsoft.com/en-us/azure/active-directory/reports-monitoring/reference-audit-activities
- Official "Add member to group" sample entry, showing the group and the
  member as two targetResources (and a capitalized "Type" key in real
  payloads):
  https://github.com/microsoftgraph/microsoft-graph-docs-contrib/blob/main/api-reference/v1.0/api/directoryaudit-list.md
- Conditional Access change format (old/new policy JSON under
  TargetResources > modifiedProperties), updated 2026-03-24:
  https://learn.microsoft.com/en-us/azure/active-directory/conditional-access/troubleshoot-policy-changes-audit-log

Mapping (activity display names taken verbatim from the activity catalog):

- "Add/Remove member to group" and "Add/Remove owner to group" become
  principal add_group / remove_group events. The member is the User-typed
  targetResource; the group is the Group-typed one. If no User target is
  present, additionalDetails values that look like a GUID or a user
  principal name are used as a fallback. If the member cannot be
  identified, the entry becomes an audit passthrough.
- "Add/Update/Delete Conditional Access policy" become control
  create/update/delete events for control id "ca-policy-<policy id>". v0
  projects the policy to an on/off control (kind policy_active) using the
  policy "state" field ("enabled"/"disabled"); the full Conditional Access
  policy kind is roadmap. The state is read from modifiedProperties: either
  a full policy JSON in oldValue/newValue, or a flat state pair.
- Everything else becomes an audit passthrough event: it appears on the
  timeline and in blame candidates, but never changes evaluation.

Only entries with result "success" are mapped; failures did not change
state and are skipped (counted).
"""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sdg.events import ChangeEvent
from sdg.model import SecurityEnvironment

SOURCE = "entra-audit"
CONTROL_CLASS = "identity"
CONTROL_KIND = "policy_active"
CONTROL_PREFIX = "ca-policy-"

GROUP_ACTIVITIES = {
    "Add member to group": ("add_group", False),
    "Remove member from group": ("remove_group", False),
    "Add owner to group": ("add_group", True),
    "Remove owner from group": ("remove_group", True),
}
CA_ACTIVITIES = {
    "Add Conditional Access policy": "create",
    "Update Conditional Access policy": "update",
    "Delete Conditional Access policy": "delete",
}

# Real tenants do not always emit the catalog's casing: a production tenant
# verified 2026-12-23 logs "Update conditional access policy" (lowercase)
# where the activity catalog says "Update Conditional Access policy".
# Match case-insensitively so both spellings map.
GROUP_ACTIVITIES_BY_KEY = {k.lower(): v for k, v in GROUP_ACTIVITIES.items()}
CA_ACTIVITIES_BY_KEY = {k.lower(): v for k, v in CA_ACTIVITIES.items()}

_GUID = re.compile(r"^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")


class AdapterError(ValueError):
    """Raised when an export document is malformed."""


@dataclass
class AdapterResult:
    events: list[ChangeEvent] = field(default_factory=list)
    stats: dict[str, int] = field(default_factory=dict)


def load_export(path: str | Path) -> list[dict[str, Any]]:
    """Load audit entries from a Graph response object or JSONL file."""
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        data = None
    if isinstance(data, dict) and isinstance(data.get("value"), list):
        entries = data["value"]
    elif data is not None and isinstance(data, list):
        entries = data
    else:
        entries = []
        for lineno, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as exc:
                raise AdapterError(f"{path}:{lineno}: invalid JSON: {exc}") from exc
            if not isinstance(entry, dict):
                raise AdapterError(f"{path}:{lineno}: expected an object")
            entries.append(entry)
    if not entries:
        raise AdapterError(f"{path}: no audit entries found")
    return entries


def adapt_export(path: str | Path, baseline: SecurityEnvironment | None = None) -> AdapterResult:
    """Load an export and adapt it; optionally validate targets against a baseline."""
    return adapt_entries(load_export(path), baseline)


def adapt_entries(
    entries: list[dict[str, Any]], baseline: SecurityEnvironment | None = None
) -> AdapterResult:
    stats: Counter[str] = Counter()
    stats["total_entries"] = len(entries)
    events: list[ChangeEvent] = []
    # Process in replay order so the simulated control set below matches what
    # replay will see.
    entries = sorted(
        entries, key=lambda e: (_normalize_ts(e.get("activityDateTime")), str(e.get("id") or ""))
    )
    # Simulated control existence: starts from the baseline and follows every
    # create/delete in the export, so an update after an in-history delete is
    # routed as a create instead of failing replay with "does not exist".
    simulated_controls = (
        {c.id for c in baseline.controls} if baseline is not None else None
    )
    for entry in entries:
        event = _adapt_one(entry, baseline, stats, simulated_controls)
        if event is not None:
            events.append(event)
    events.sort(key=lambda e: (e.ts, e.id))
    return AdapterResult(events=events, stats=dict(sorted(stats.items())))


def _adapt_one(
    entry: dict[str, Any],
    baseline: SecurityEnvironment | None,
    stats: Counter[str],
    simulated_controls: set[str] | None,
) -> ChangeEvent | None:
    activity = entry.get("activityDisplayName")
    if not isinstance(activity, str) or not activity:
        stats["passthrough_no_activity"] += 1
        return _passthrough(entry, "no activity name", stats)
    result = entry.get("result", "success")
    if result != "success":
        # A failed operation did not change state.
        stats["skipped_failed"] += 1
        return None

    actor = _actor(entry)
    ts = _normalize_ts(entry.get("activityDateTime"))
    common = {"actor": actor, "ts": ts, "source": SOURCE}

    if activity.lower() in GROUP_ACTIVITIES_BY_KEY:
        return _adapt_group_activity(entry, activity, common, baseline, stats)
    if activity.lower() in CA_ACTIVITIES_BY_KEY:
        return _adapt_ca_activity(
            entry, activity, common, baseline, stats, simulated_controls
        )

    stats["passthrough_unmapped_activity"] += 1
    return _passthrough(entry, f"unmapped activity {activity!r}", stats, common=common)


# --- group membership ---


def _adapt_group_activity(
    entry: dict[str, Any],
    activity: str,
    common: dict[str, Any],
    baseline: SecurityEnvironment | None,
    stats: Counter[str],
) -> ChangeEvent:
    operation, is_owner = GROUP_ACTIVITIES_BY_KEY[activity.lower()]
    group_target = _find_target(entry, "group")
    member = _member_from_entry(entry)
    note = activity + (" (owner)" if is_owner else "")
    group = group_target.get("id") if group_target else None
    if group_target is None or not isinstance(group, str) or not group:
        stats["passthrough_no_group_target"] += 1
        return _passthrough(entry, "no usable Group-typed targetResource", stats, common=common, note=note)
    if member is None:
        stats["passthrough_member_not_identified"] += 1
        return _passthrough(
            entry, "member not identified (no User targetResource)", stats, common=common, note=note
        )
    if baseline is not None and baseline.principal(member) is None:
        stats["passthrough_principal_not_in_baseline"] += 1
        return _passthrough(entry, "principal not in baseline", stats, common=common, note=note)
    stats["mapped_group_membership"] += 1
    return ChangeEvent(
        id=str(entry.get("id") or "unknown-entry"),
        target=f"principal:{member}",
        operation=operation,
        state_after={"group": group},
        note=note,
        **common,
    )


def _member_from_entry(entry: dict[str, Any]) -> str | None:
    """Identify the member of a group operation, best effort, documented order.

    1. A User-typed targetResource (id, or userPrincipalName when id is null).
    2. A Device-typed targetResource: devices are valid group members and
       valid principals in the IR (a real tenant verified 2026-12-23 logs
       Device+Group pairs for this activity).
    3. An additionalDetails value that looks like a GUID or a UPN.
    """
    for rtype in ("user", "device"):
        for target in _targets(entry):
            if _resource_type(target) != rtype:
                continue
            identifier = target.get("id") or target.get("userPrincipalName")
            if isinstance(identifier, str) and identifier:
                return identifier
    for detail in entry.get("additionalDetails") or []:
        value = detail.get("value") if isinstance(detail, dict) else None
        if isinstance(value, str) and (_GUID.match(value) or ("@" in value and " " not in value)):
            return value
    return None


# --- Conditional Access policies ---


def _adapt_ca_activity(
    entry: dict[str, Any],
    activity: str,
    common: dict[str, Any],
    baseline: SecurityEnvironment | None,
    stats: Counter[str],
    simulated_controls: set[str] | None,
) -> ChangeEvent | None:
    operation = CA_ACTIVITIES_BY_KEY[activity.lower()]
    new_state, old_state, policy_id = _ca_states(entry)
    if policy_id is None:
        policy_target = _find_target(entry, "policy")
        if policy_target is not None and isinstance(policy_target.get("id"), str):
            policy_id = policy_target["id"]
    if policy_id is None:
        stats["passthrough_ca_no_policy_id"] += 1
        return _passthrough(entry, "policy id not found", stats, common=common, note=activity)
    control_id = CONTROL_PREFIX + str(policy_id)
    # Without a baseline there is nothing to simulate against; replay itself
    # fails loudly on a missing control, which is the honest signal.
    exists = simulated_controls is None or control_id in simulated_controls

    if operation == "delete":
        if simulated_controls is not None and not exists:
            stats["passthrough_control_not_in_baseline"] += 1
            return _passthrough(entry, "control not in baseline", stats, common=common, note=activity)
        if simulated_controls is not None:
            simulated_controls.discard(control_id)
        stats["mapped_ca_control"] += 1
        return ChangeEvent(
            id=str(entry.get("id") or "unknown-entry"),
            target=f"control:{control_id}",
            operation="delete",
            note=activity,
            **common,
        )

    if new_state is None:
        stats["passthrough_ca_state_not_derivable"] += 1
        return _passthrough(entry, "CA state not derivable from modifiedProperties", stats,
                           common=common, note=activity)

    state_after = {"active": new_state}
    state_before = {"active": old_state} if old_state is not None else None

    if simulated_controls is not None and not exists and operation == "update":
        # Cold start or in-history delete: the control is absent at this
        # point in replay, so create it instead of updating.
        simulated_controls.add(control_id)
        stats["downgraded_update_to_create"] += 1
        return ChangeEvent(
            id=str(entry.get("id") or "unknown-entry"),
            target=f"control:{control_id}",
            operation="create",
            state_after={"class": CONTROL_CLASS, "kind": CONTROL_KIND, "state": state_after},
            note=f"{activity} (control not present at this point; emitted as create)",
            **common,
        )
    if simulated_controls is not None and exists and operation == "create":
        stats["downgraded_create_to_update"] += 1
        return ChangeEvent(
            id=str(entry.get("id") or "unknown-entry"),
            target=f"control:{control_id}",
            operation="update",
            state_after=state_after,
            state_before=state_before,
            note=f"{activity} (control already present; emitted as update)",
            **common,
        )

    if operation == "create" and simulated_controls is not None:
        simulated_controls.add(control_id)
    stats["mapped_ca_control"] += 1
    return ChangeEvent(
        id=str(entry.get("id") or "unknown-entry"),
        target=f"control:{control_id}",
        operation=operation,
        state_after=state_after if operation == "update"
        else {"class": CONTROL_CLASS, "kind": CONTROL_KIND, "state": state_after},
        state_before=state_before,
        note=activity,
        **common,
    )


def _ca_states(entry: dict[str, Any]) -> tuple[bool | None, bool | None, str | None]:
    """Extract (new active, old active, policy id) from modifiedProperties.

    Handles both documented shapes: a full policy JSON in oldValue/newValue
    (the Conditional Access troubleshooting page format) and a flat
    state pair (displayName "state", values "enabled"/"disabled").
    """
    new_state: bool | None = None
    old_state: bool | None = None
    policy_id: str | None = None
    for target in _targets(entry):
        for prop in target.get("modifiedProperties") or []:
            if not isinstance(prop, dict):
                continue
            name = str(prop.get("displayName") or "").lower()
            for value_key, slot in (("newValue", "new"), ("oldValue", "old")):
                raw = prop.get(value_key)
                if not isinstance(raw, str) or not raw:
                    continue
                parsed = _policy_state(raw)
                if parsed is not None:
                    active = parsed == "enabled"
                    if slot == "new":
                        new_state = active
                    else:
                        old_state = active
                elif name == "state" and raw in ("enabled", "disabled"):
                    if slot == "new":
                        new_state = raw == "enabled"
                    else:
                        old_state = raw == "enabled"
            # A full policy JSON may also carry the policy id.
            raw_new = prop.get("newValue")
            if isinstance(raw_new, str):
                try:
                    doc = json.loads(raw_new)
                except json.JSONDecodeError:
                    doc = None
                if isinstance(doc, dict) and isinstance(doc.get("id"), str):
                    policy_id = doc["id"]
    return new_state, old_state, policy_id


def _policy_state(raw: str) -> str | None:
    """Return the policy state string if raw parses to a policy object."""
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if isinstance(doc, dict):
        state = doc.get("state")
        if isinstance(state, str):
            return state
    return None


# --- passthrough ---


def _passthrough(
    entry: dict[str, Any],
    reason: str,
    stats: Counter[str],
    common: dict[str, Any] | None = None,
    note: str | None = None,
) -> ChangeEvent:
    stats["passthrough"] = stats.get("passthrough", 0) + 1
    common = common or {"actor": _actor(entry), "ts": _normalize_ts(entry.get("activityDateTime"))}
    if note:
        note = f"{note}: {reason}"
    else:
        note = reason
    payload = {
        "activity": entry.get("activityDisplayName"),
        "category": entry.get("category"),
        "operationType": entry.get("operationType"),
        "loggedByService": entry.get("loggedByService"),
        "reason": reason,
        "targets": [
            {"id": t.get("id"), "type": _resource_type(t), "displayName": t.get("displayName")}
            for t in _targets(entry)
        ],
    }
    return ChangeEvent(
        id=str(entry.get("id") or "unknown-entry"),
        target=f"audit:{entry.get('id') or 'unknown-entry'}",
        operation="record",
        state_after=payload,
        note=note or reason,
        **common,
    )


# --- shared helpers ---


def _targets(entry: dict[str, Any]) -> list[dict[str, Any]]:
    targets = entry.get("targetResources")
    if not isinstance(targets, list):
        return []
    return [t for t in targets if isinstance(t, dict)]


def _resource_type(target: dict[str, Any]) -> str:
    # Real payloads have been observed with a capitalized "Type" key; the
    # resource schema documents "type". Accept both.
    value = target.get("type") or target.get("Type")
    return value.lower() if isinstance(value, str) else ""


def _find_target(entry: dict[str, Any], rtype: str) -> dict[str, Any] | None:
    for target in _targets(entry):
        if _resource_type(target) == rtype:
            return target
    return None


def _actor(entry: dict[str, Any]) -> str:
    initiated = entry.get("initiatedBy") or {}
    user = initiated.get("user") or {}
    for key in ("userPrincipalName", "displayName", "id"):
        value = user.get(key)
        if isinstance(value, str) and value:
            return value
    app = initiated.get("app") or {}
    for key in ("displayName", "appId", "id"):
        value = app.get(key)
        if isinstance(value, str) and value:
            return value
    return "unknown"


def _normalize_ts(value: Any) -> str:
    if not isinstance(value, str) or not value:
        return "1970-01-01T00:00:00Z"
    if value.endswith("+00:00"):
        return value[: -len("+00:00")] + "Z"
    return value