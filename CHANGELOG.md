# Changelog

Notable changes per release. Both packages ship at one version while the
tracks evolve together.

## v0.1.0 - 2026-12-23

Initial public release: two independent tracks over one shared contract.

### scme - Security Control Mutation Engine

- Commands: `check`, `mutate`, `essential`, `minimize`, `pairs`,
  `invariants`.
- Eight control kinds: `policy_active`, `mfa_requirement`,
  `conditional_access`, `group_restriction`, `edr_policy`, `firewall`,
  `backup_immutability`, `application_scopes`.
- Mutations target three kinds: controls, principals, and edges
  (adr/0004).
- `mutate` reports the inclusion-minimal violating subset of a mutation set
  via delta debugging; `minimize` minimizes further; `pairs` reports the
  pairs that matter when single-disable shows a control redundant alone.
- Invariant suite: `protected_resources`, `admin_reachability`,
  `separation_of_duties`, `least_privilege`, `recovery_independence`.
- Input is JSON, or YAML through the optional `scme[yaml]` extra (adr/0009).
- Community mutation packs load from the `scme.packs` entry point group
  (adr/0010).

### sdg - Security Drift Genealogy

- Commands: `replay`, `blame`, `restore-plan`, `entra-import`,
  `entra-login`, `entra-fetch-audit`, `entra-fetch-ca`,
  `entra-fetch-group-members`, `entra-build-baseline`,
  `firewall-build-baseline`.
- Replay reconstructs the environment at every step; blame names the first
  break and the joint causes; restore-plan returns the complete lattice of
  minimal revert sets, verified by re-evaluation, including field-level
  reverts for repeated changes.
- Entra audit exports convert to change events (adr/0005); CA policy and
  group membership exports build a baseline environment (adr/0007).
- Windows Firewall rule exports build a baseline with one mutable
  `firewall` control.

### Cross-track

- `schema/`: the posture/v0 SecurityEnvironment JSON Schema plus the
  conformance cases both test suites execute.
- `scripts/drift_bridge.py` converts an sdg ChangeEvent drift history into
  scme mutations; its `verify` mode proves the two replays agree (adr/0008).
- `scripts/generate_conformance.py` regenerates the conformance cases from
  the registries.

### Repo

- MIT license; both packages stdlib-only at runtime (adr/0003).
- Social preview banner in `assets/`.