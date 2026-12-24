# 7. Conditional access modeling and the tenant baseline builder

Date: 2026-12-23

## Context

The Entra adapter (adr/0005) maps CA policy changes to control state, but
the replayed baselines carried no edges, so real-history replay ran clean
by construction. Surfacing actual violations needs the CA policies modeled
as scope: who is covered, by which policy, guarding which application.

## Verified sources (retrieved 2026-12-23)

- List group members (page updated 2025-07-23):
  https://learn.microsoft.com/en-us/graph/api/group-list-members?view=graph-rest-1.0
  Least privileged delegated permission: GroupMember.ReadBasic.All. The
  operation is not transitive: members can be groups, so nested expansion
  is the caller's job. In v1.0 service principals are omitted from the
  member list (known Graph issue).
- CA policy condition shapes observed in the live tenant match the
  documented directoryAudit modifiedProperties JSON (adr/0005):
  conditions.users.includeGroups/excludeGroups/includeUsers/excludeUsers,
  conditions.applications.includeApplications, grantControls, state.

## Decision

- New control kind `conditional_access`, registered in both tracks and
  pinned by conformance cases. Scope lives in control state, Entra-style:
  `include_users`, `include_groups`, `exclude_users`, `exclude_groups`.
  Exclusions win over inclusions; empty include lists cover every
  principal. Mutation ops `add_excluded_user` / `add_excluded_group`
  simulate scope drift; `disable` works via the primary-flag table.
- New builder package `sdg/export/` (pure functions, no network):
  - One policy becomes one control. `state` maps to `active` only for
    "enabled"; report-only and disabled map to false.
  - Covered applications become protected resources: `app-<id>` per
    explicit application, or one `ca-all-apps` resource for all-apps
    policies.
  - Group scope expands to leaf users through the fetched membership map
    (nested groups recurse with a cycle guard). Principals carry the
    transitive group closure, which is what replay's include/exclude
    matching evaluates against.
  - One edge per (user, policy) pair per covered resource, requiring that
    policy's control. Users excluded at build time get no edge, so the
    baseline reflects today's intentional exclusions; later membership
    changes are drift the replay evaluates.
  - Report-only policies produce active=false controls and open edges on
    purpose: the baseline doubles as an inventory of reachability that is
    not enforced today.
- New commands: `sdg entra-fetch-group-members` (recursive,
  GroupMember.ReadBasic.All) and `sdg entra-build-baseline` (validates the
  built environment before writing).

## Validation against the real tenant (2026-12-23)

- Members fetched with the existing token (no re-login needed): 6 groups,
  52 member ids, no nested groups.
- Baseline: 11 policies -> 11 controls, 4 resources, 72 principals, 116
  edges. Baseline violations: 75, all from the 4 report-only policies -
  the unenforced-reachability inventory.
- Full replay of the 30-day history (2019 versions) against the CA-modeled
  baseline: zero violations beyond the baseline. The window's 7 CA events
  were 2 adds of report-only policies and 5 updates that did not flip
  enforcement; none of the 321 membership events touched a CA-scoped
  group. The delta machinery is proven by the conformance fixtures; this
  tenant simply had no opening drift in the window.