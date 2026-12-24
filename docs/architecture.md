# Architecture

Both tracks implement the same contract: the Security Environment IR
(`posture/v0`) and one invariant family. Neither package imports the other.
The contract lives in `schema/`; both test suites enforce it by executing
`schema/conformance/v0/evaluator-cases.json`.

## Security Environment IR (posture/v0)

JSON documents describing security state, provider-agnostic. Top level:
`apiVersion`, `kind`, `meta`, `principals`, `resources`, `controls`, `edges`.
Full field reference: `schema/security-environment.schema.json`.

- **Principal**: an actor (user, service, device, group) with group
  memberships and an optional `permissions` list (permission labels it
  declares/holds; audited by the least_privilege invariant).
- **Resource**: a protected thing (management plane, data, backup, network,
  application). `protection: required` opts it into the invariant.
  `admin_groups` lists groups whose members are legitimate for the resource;
  evaluation skips those members. `backup_of` (optional) names the primary
  resource this one backs up; the recovery_independence invariant audits it.
- **Control**: a defensive control with a `class` (identity, endpoint,
  network, cloud_permission, workflow, recovery), a `kind` (evaluator
  semantics), and free-form `state`.
- **Edge**: directed reachability from a principal to a principal or
  resource, `via` a mechanism, `requires` a list of control ids, optional
  `workload` label for kind-specific logic, and an optional `grants` list
  (permission labels an open traversal grants; the least_privilege invariant
  computes a principal's reachable permissions as the union of these).

## Evaluation semantics

Deterministic; the same inputs always produce the same report.

1. A control kind function answers: is this control **effective** for this
   principal on this edge? Core kinds:
   - `mfa_requirement`: effective iff `enforced` and the principal is not in
     `exceptions`.
   - `policy_active`: effective iff `active`.
   - `conditional_access`: effective iff `active`; `exclude_users` /
     `exclude_groups` win, an empty include list means every principal,
     otherwise the principal must be an included user or a member of an
     included group (Entra CA modeling, adr/0007).
   - `edr_policy`: effective iff `active` and the edge workload is not in
     `exclusions`.
   - `group_restriction`: effective iff `default_deny` and the principal is
     in no `allowed_groups` entry (`*` disables).
   - `firewall`: effective iff `active` and the edge's `via` protocol is not
     in `allow_protocols` and the edge workload is not in `allow_workloads`
     (an allow rule bypasses inspection).
   - `backup_immutability`: effective iff `immutable` (recovery control; guards
     the recovery path while the backup copy is tamper-proof).
   - `application_scopes`: effective iff `enforced` and the principal is not
     in `exempted_apps` (OAuth app scope enforcement).
2. An **edge is blocked** when at least one required control is effective.
   An edge with no required controls is never blocked.
3. An **open path** is a simple path whose edges are all unblocked.
4. **Invariant v0 (protected_resources)**: for every resource with
   `protection: required`, no open path may exist from any principal outside
   its `admin_groups`. Each such path is one violation.

protected_resources is the first member of a pluggable invariant suite
(`scme/src/scme/invariants.py`, `scme invariants`): each invariant is a
registered `(env, baseline) -> findings` function. Alongside it ship
`admin_reachability` (a required resource's declared admins must be able to
reach it), `separation_of_duties` (no principal holds both an approval-gated
and an execution-gated open path to a resource; approval edges require
workflow-class controls), `least_privilege` (a principal's reachable
permissions must not exceed the permissions it holds), and
`recovery_independence` (a recovery edge to a resource that declares
`backup_of` must not be guarded solely by controls the primary also requires).

Unknown control kinds are errors, not silent passes.

## scme: forward mutation

- `model.py` loads/validates/clones environments. Purely functional:
  mutations and evaluation never modify the input. `io.py` parses input by
  suffix: `.json` is stdlib, `.yaml`/`.yml` is pyyaml (optional extra,
  adr/0009), and both load to the same IR.
- `modules/` is the plugin surface: `register_kind`, `register_op`,
  `register_principal_op`, and `register_env_op` populate `EFFECTIVE_FOR`,
  `MUTATION_OPS`, `PRINCIPAL_OPS`, and `ENV_OPS`. The core pack registers the
  kinds above and the core ops `disable`, `add_exception`, `add_exclusion`,
  `expand_groups`, `set_state`, `replace_state` (controls), `add_group`,
  `remove_group` (principals), `add_edge`, `remove_edge` (environment); each
  control kind may register its own ops (for example `add_allow_protocol` for
  firewalls, `add_scope_exemption` for app scopes). Community packs load from
  the `scme.packs` entry point group at import (adr/0010).
- Mutations target three kinds (adr/0004): `control` (default), `principal`,
  and `edge`. JSON mutation entries name the target with the kind key
  (`"control": ...`, `"principal": ...`, `"edge": ...`).
- `mutations.py` applies a mutation list to a cloned environment and
  revalidates afterwards.
- `evaluator.py` implements the semantics above. With a baseline supplied,
  violations also report `weakened_controls`: controls that were effective in
  the baseline and are ineffective now.
- `minimize.py` is delta debugging over mutation sets: drop any mutation
  whose removal keeps at least one violation. Result is inclusion-minimal for
  "some violation", not per-violation, and not necessarily minimum
  cardinality.
- `essential.py` disables each control alone and counts violations.
  Load-bearing means the count rises. Individually redundant controls are
  those whose partner still guards the path.

## sdg: backward reconstruction

- `events.py` defines `ChangeEvent` and the JSONL adapter. The adapter
  contract for future sources (Entra audit logs, Group Policy, firewall
  diffs): yield `ChangeEvent` objects; `load_jsonl` stable-sorts them by
  `(ts, id)`.
- Event targets are `control:<id>`, `principal:<id>`, or `edge:<id>`
  (adr/0004), plus the `audit:<id>` passthrough kind for source adapters
  (adr/0005): recorded on the timeline, never evaluated, never reverted.
- Source adapters live in `sdg/src/sdg/adapters/`. The Entra adapter
  (`adapters/entra.py`) converts Graph audit exports into events; its module
  docstring cites the verified documentation sources. CLI: `sdg entra-import`.
- Delegated authentication lives in `sdg/src/sdg/auth/entra.py` (adr/0006):
  stdlib device-code login plus read-only Graph fetches for audit entries,
  CA policies, and group memberships. Tokens cache outside the repo (0600);
  tenant data lands in gitignored `.tenant-data/`. CLI: `sdg entra-login`,
  `sdg entra-fetch-audit`, `sdg entra-fetch-ca`,
  `sdg entra-fetch-group-members`.
- Baseline builders live in `sdg/src/sdg/export/` (adr/0007): pure functions
  turning tenant exports into a SecurityEnvironment. The Entra builder maps
  CA policies to `conditional_access` controls, applications to protected
  resources, and group scope to per-user edges, so replay can evaluate real
  CA history. CLI: `sdg entra-build-baseline`. The firewall builder maps a
  `Get-NetFirewallRule` export to one `firewall` control: active from an
  optional profile export, allow protocols and workloads from enabled Allow
  rules. The export names mechanisms, not topology, so the built environment
  carries no edges; merge the control into a baseline that has reachability.
  CLI: `sdg firewall-build-baseline`.
- `replay.py` applies events to a cloned baseline, revalidates after every
  event, and evaluates every version.
- `genealogy.py` answers these questions:
  - first break: earliest dirty version.
  - joint causes: minimal subsets of pre-break changes that are individually
    clean on the baseline but violate together. Exhaustive enumeration up to
    a small candidate cap; delta debugging (ddmin) beyond it, which finds
    minimal violating subsets of any size in near-linear evaluations.
  - minimal revert set: smallest set of reverts (each target restored to its
    baseline value) that cleans the first-break environment, verified by
    re-evaluation.
  - alternative revert sets: every other inclusion-minimal revert set, so
    the report lists every minimal restore option.
  - field-level revert: `minimal_field_revert` splits one event into its
    individually revertible fields (state keys, group changes, edge
    attributes) and returns the smallest subset whose revert to baseline
    cleans the break, preserving the event's other changes. The restore plan
    surfaces it as a narrower option (adr/0008, roadmap sdg #4).
- `evaluate.py` is sdg's own implementation of the semantics. Deliberate
  duplication; the conformance cases keep the two in line.

## CLI contract

Both CLIs: argparse, stdlib only, `--json` for machine-readable output.

Exit codes: `0` clean/informational, `1` violations found, `2` usage or
parse error. `scme check` returns 1 on baseline violations so CI can gate on
it. `sdg replay` returns 1 when any version is dirty; `sdg blame` returns 1
when a break exists; `sdg restore-plan` returns 0 when verification is clean.

## Conformance

`schema/conformance/v0/evaluator-cases.json` holds environment snapshots and
their expected violation counts. Both test suites execute every case, so a
semantic change in one package fails the other's suite until both are
updated. Regenerate it with `scripts/generate_conformance.py` (run from the
repo root with `PYTHONPATH=scme/src`); do not edit it by hand.

## Cross-track

scme and sdg are independent packages that never import each other, and they
share two seams:

- **Conformance cases** (above) enforce the same evaluator semantics in both.
- **Drift bridge** (`scripts/drift_bridge.py`) converts an sdg ChangeEvent drift
  history into the scme mutations that reproduce it, so scme's mutation analysis
  can run over real drift. Its `verify` mode replays the drift both ways and
  proves the two environments agree; a cross-track test pins that for every
  fixture story. adr/0008 maps the vocabulary (revert is baseline-relative,
  mutation is absolute). The bridge lives at repo level and imports both
  packages, so neither package depends on the other.