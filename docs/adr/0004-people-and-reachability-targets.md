# 4. People and reachability as first-class targets

Date: 2026-12-23

## Context

v0 could only weaken controls: scme mutations transformed control state and
sdg events updated control state. But most real drift is not control state.
It is a user joining a group, a service account gaining a path, a new
reachability link appearing during a migration. Without principal and edge
targets, sdg could not explain the most common way environments become
vulnerable, and scme could not test the same drift forward.

## Decision

Both tracks model three target kinds, dispatched by a prefix on the target id:

- `control:<id>`: state transforms (v0 behavior, unchanged).
- `principal:<id>`: group membership. scme ops `add_group` / `remove_group`
  (idempotent add, no-op remove); sdg operations `add_group` /
  `remove_group` / `update` (update replaces the full membership list,
  matching control-update semantics).
- `edge:<id>`: reachability. scme env ops `add_edge` / `remove_edge`; sdg
  operations `create` / `delete`. An added edge with empty `requires` is
  unguarded and breaks the invariant immediately.

Design points:

- The evaluator is unchanged. It already reads principals and edges
  dynamically, so membership and edge changes flow through the same
  blocked/open-path semantics. New behavior comes only from new ways to
  change the environment.
- Environments are revalidated after every mutation (scme) and every event
  (sdg), so dangling references fail at the change that caused them.
- Mutation entries in JSON name their target with the kind key
  (`"control": ...`, `"principal": ...`, `"edge": ...`); event targets use
  the `kind:id` string. Both keep v0 documents working unchanged.
- sdg reports alternative minimal revert sets, because a breaking pair has
  more than one minimal restore (revert the grant or revert the membership).
  The report shows the chosen set plus the alternatives, each verified clean.

## Consequences

Positive:

- Both fixture stories now mirror each other: scme weakens forward, sdg
  reconstructs backward, same invariant, same environment shape.
- The Entra adapter (roadmap) maps directly onto these targets: audit-log
  group claims become principal events, app registration and network changes
  become edge events.

Negative:

- The op registries grew from two to four (kinds, control ops, principal
  ops, env ops). Registration stays in one module pack, so the surface is
  still small.
- Revert of a principal or edge event restores the baseline value of the
  whole target, not a per-field diff. Fine when a target changes once; a
  history that changes the same principal repeatedly needs field-level
  revert (roadmap).