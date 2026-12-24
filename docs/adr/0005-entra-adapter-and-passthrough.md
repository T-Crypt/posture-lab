# 5. Microsoft Entra adapter and passthrough events

Date: 2026-12-23

## Context

The roadmap's next sdg capability is a real audit-log adapter. Operator rule
for this repo: data shapes and API behavior come from the latest public
documentation, verified at build time, not from training knowledge. The
Entra activity catalog is large (hundreds of activities across dozens of
categories) and changes periodically, so the adapter cannot map everything
onto the three evaluable target kinds (control, principal, edge).

## Verified sources (retrieved 2026-12-23)

- directoryAudit resource, v1.0 (page updated 2024-05-23): field names
  activityDateTime, activityDisplayName, category, result, initiatedBy,
  targetResources, additionalDetails. Beta (page updated 2026-10-23) keeps
  the same names.
  https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0
- targetResource (updated 2026-07-03): id, displayName, type,
  userPrincipalName, modifiedProperties.
  https://learn.microsoft.com/en-us/graph/api/resources/targetresource?view=graph-rest-1.0
- modifiedProperty (updated 2026-07-03): displayName, oldValue, newValue.
  https://learn.microsoft.com/en-us/graph/api/resources/modifiedproperty?view=graph-rest-1.0
- keyValue (updated 2026-07-03): key, value.
  https://learn.microsoft.com/en-us/graph/api/resources/keyvalue?view=graph-rest-1.0
- auditActivityInitiator (updated 2026-07-03): user / app identities.
  https://learn.microsoft.com/en-us/graph/api/resources/auditactivityinitiator?view=graph-rest-1.0
- Activity catalog (current): "Add/Remove member to group",
  "Add/Remove owner to group" (GroupManagement); "Add/Update/Delete
  Conditional Access policy" (Policy category).
  https://learn.microsoft.com/en-us/azure/active-directory/reports-monitoring/reference-audit-activities
- Official "Add member to group" sample entry: the group and the member
  appear as two targetResources, and real payloads use a capitalized "Type"
  key.
  https://github.com/microsoftgraph/microsoft-graph-docs-contrib/blob/main/api-reference/v1.0/api/directoryaudit-list.md
- Conditional Access change format: old and new policy JSON under
  TargetResources > modifiedProperties (page updated 2026-03-24).
  https://learn.microsoft.com/en-us/azure/active-directory/conditional-access/troubleshoot-policy-changes-audit-log

## Decision

- Input: a Microsoft Graph response object ({"value": [...]}) or JSONL with
  one entry per line. v1.0 field names; both "type" and "Type" accepted on
  target resources because the official sample shows the capitalized form.
- Mapped activities (exact display names from the catalog):
  - "Add/Remove member to group" and "Add/Remove owner to group" become
    principal add_group / remove_group events. Member resolution order:
    User-typed targetResource (id, else userPrincipalName); then an
    additionalDetails value that looks like a GUID or UPN; else passthrough.
  - "Add/Update/Delete Conditional Access policy" become control
    create/update/delete events for control id "ca-policy-<policy id>",
    projected to kind policy_active using the policy "state" field. State is
    read from modifiedProperties in either documented shape: full policy
    JSON in oldValue/newValue, or a flat state pair.
- Everything else becomes a passthrough event: new target kind
  "audit:<id>", operation "record". Replay applies it as a no-op and reverts
  are no-ops, so passthrough events appear on the timeline and in blame
  candidates without touching evaluation.
- Entries with result other than "success" are skipped: a failed operation
  did not change state.
- Baseline awareness (optional --baseline): mapped events whose principal is
  missing from the baseline downgrade to passthrough; CA update to a control
  missing from the baseline emits create instead; CA create for a control
  already present emits update instead. Controls created by earlier events
  in the same export are tracked, so a later delete of them still maps.
  Entries are processed in replay order (ts, id).

## Consequences

Positive:

- Real tenant exports flow into replay and blame today; unmapped activity is
  visible on the timeline instead of silently dropped.
- The CA projection (on/off) keeps real policy changes evaluable with the
  existing kinds; a future conditional_access_policy kind can replace the
  projection without changing the adapter's input handling.
- The passthrough kind is the pressure valve for a catalog that changes
  monthly: new activities appear as passthroughs, not parse failures.

Negative:

- The on/off projection loses grant controls, conditions, and exclusions.
  Genealogy over real CA history shows that a policy flipped, not what it
  required. Full CA kind is roadmap.
- Member resolution beyond the User-typed target is best effort; the
  additionalDetails fallback is a heuristic. Unresolvable entries
  passthrough loudly. (Validated 2026-12-23: a real tenant's unresolved
  entries were Device-typed members; resolution now accepts them.)
- A fourth target kind exists (audit). It is sdg-internal: scme mutations
  never target it, and the evaluator ignores it by construction.

## Validation findings (real tenant, 2026-12-23)

Replaying a production tenant's 30-day export (2080 entries) through the
adapter surfaced three divergences between the docs catalog and emitted
reality, all fixed and tested:

1. Activity-name casing: the tenant logs "Update conditional access
   policy" where the catalog says "Update Conditional Access policy".
   Activity matching is case-insensitive (GROUP_ACTIVITIES_BY_KEY,
   CA_ACTIVITIES_BY_KEY).
2. Device members: "Add member to group" entries can carry a
   Device-typed target instead of User. Member resolution accepts User
   first, then Device; devices are valid IR principals.
3. In-history deletes: a policy deleted and re-added inside one export
   needs a simulated control-existence set (created and deleted controls
   tracked in replay order) so a later update of a deleted control is
   emitted as create, not an update that replay would reject.

The cold-start downgrade (update to create for controls the baseline
predates) and the create-to-update downgrade (policy already exists) are
covered by the same simulated set. Full pipeline proof: 2080 entries in,
328 mapped events, 2019 replay versions, final state clean.