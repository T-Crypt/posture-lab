# Roadmap

v0 is a working slice, not a product. Ordered by what unblocks the next
capability, per track.

## Completed 2026-12-23 (post-scaffold)

- Firewall rule export builder (roadmap scme #5, firewall half):
  `sdg/src/sdg/export/firewall.py` and `sdg firewall-build-baseline` turn a
  Windows Firewall rule export (Get-NetFirewallRule joined with its port and
  application filters) into a SecurityEnvironment with one mutable `firewall`
  control. Active comes from an optional profile export; allow protocols and
  workloads come from enabled Allow rules. A test proves the built baseline
  passes `scme check`. The Windows security policies adapter stays open.
- Mutation pack loading via entry points (roadmap scme #4):
  `scme.modules.discover_packs()` imports every module published under the
  `scme.packs` entry point group at package import, so a community pack
  installs with pip and registers on the next `import scme`. Discovery is
  stdlib (`importlib.metadata`), a broken pack raises `RegistryError` naming
  it, and repeat calls are safe because imports are cached. adr/0010.
- Optional YAML input (`scme/src/scme/io.py`, roadmap scme #6):
  `load_document` dispatches on the file suffix, so `.json` stays stdlib-only
  (adr/0003) while `.yaml`/`.yml` loads through pyyaml as an optional extra
  (`scme[yaml]`). Both scme input loaders accept it - `SecurityEnvironment.load`
  and `load_mutations` - with parse errors surfacing as the loader's existing
  error type. A YAML document loads to the same IR as its JSON original; a test
  pins the cross-format equivalence. adr/0009.
- Cross-track drift bridge (`scripts/drift_bridge.py`, roadmap cross-track #1):
  a repo-level module that converts an sdg ChangeEvent drift history into the
  scme mutations that reproduce it, plus a `verify` mode that replays the drift
  both ways and proves the two environments agree. scme's mutation analysis can
  now run over real drift without either package depending on the other. A
  cross-track test pins the equivalence for every fixture story, the purity, and
  the one limitation (control create has no scme counterpart). Added scme's
  `replace_state` mutation op (exact state replacement) as the faithful
  counterpart to sdg's whole-state replace.
- Recovery-independence invariant (`scme/src/scme/invariants.py`, roadmap scme
  #2 remainder): added a `backup_of` link (optional, validated to reference an
  existing resource) to the `posture/v0` Resource IR in both tracks and in the
  JSON schema, and implemented the `recovery_independence` invariant. It flags a
  recovery edge (an edge reaching a backup) whose guards are all shared with the
  primary's controls, because such recovery depends entirely on the primary;
  a recovery edge with a backup-specific guard is independent. Silent when no
  resource declares `backup_of`.
- Field-level revert (`sdg/src/sdg/genealogy.py`, roadmap sdg #4):
  `minimal_field_revert` splits one change event into its individually
  revertible fields (control state keys, principal group changes, edge
  attributes) and returns the smallest subset whose revert to baseline cleans
  the first-break environment, preserving the event's other changes. A
  target-granular revert restores the whole baseline value, so an `update`
  that expanded allowed_groups and reticketed in one breath reverted both;
  the field-level revert reverts only the breaking field. `restore_plan`
  surfaces it as a `narrower_field_revert` option and the blame/restore-plan
  CLIs print it. The `field-revert.env.json` fixture demonstrates the story.
  216 tests.
- Firewall, backup-immutability, and app-scope control kinds
  (`scme/src/scme/modules/core.py`, `sdg/src/sdg/evaluate.py`, roadmap scme
  #1): three new registry entries, each a distinct effectiveness-dependency
  shape - `firewall` guards an edge unless its protocol or workload is in the
  allow list (edge-attribute based), `backup_immutability` guards while the
  backup copy is immutable (state-only, recovery control), and
  `application_scopes` guards an app unless exempted (principal based). New
  mutation ops `add_allow_protocol`, `add_allow_workload`,
  `add_scope_exemption`; `disable` works through the per-kind primary flag.
  The `controls.env.json` fixture and seven conformance cases run through
  both tracks' evaluators, and a registry-sync test pins that scme's
  EFFECTIVE_FOR and sdg's KIND_EFFECTIVE list the same kinds. 209 tests.
- Full lattice of minimal revert sets (`sdg/src/sdg/genealogy.py`, roadmap
  sdg #5): `alternative_revert_sets` now finds every inclusion-minimal revert
  set of any size that cleans the first-break environment. Small candidate
  sets (up to MAX_ALTERNATIVE_CANDIDATES) are enumerated completely by
  recursive exclusion (complete when the cleaning predicate is monotone);
  larger sets use the greedy primary plus exclusion alternatives, scaling to
  near-linear evaluations per set. Replaces the old enumeration capped at
  subset size 2 that dropped to size 1 for large histories. Measured: a
  42-candidate history resolves in 83 evaluations versus 861 for a pairwise
  scan, and a size-2 minimal set padded past the threshold is found by the
  delta path where the old size-1 fallback reported nothing.
- Delta debugging joint-cause search (`sdg/src/sdg/genealogy.py`, roadmap
  sdg #3): `ddmin_minimal_violation` reduces a large candidate set to a
  minimal violating subset in near-linear evaluations (Zeller's ddmin: chunk
  bisection plus a single-element refinement pass). `joint_causes` dispatches
  on size - exhaustive enumeration up to MAX_JOINT_CANDIDATES (complete up
  to MAX_JOINT_SIZE), delta debugging beyond it (any subset size). Measured:
  a 42-candidate history with a hidden pair resolves in 17 evaluations
  versus 861 for a pairwise scan, and the delta path matches the exhaustive
  result on the membership fixture.
- `conditional_access` control kind in both tracks (adr/0007): Entra-style
  include/exclude scope semantics in control state, exclusion ops for
  drift simulation, conformance cases for the scope matrix.
- Tenant baseline builder (`sdg/src/sdg/export/entra.py`,
  `sdg entra-build-baseline`, `sdg entra-fetch-group-members`):
  CA policies + group memberships become a scoped baseline IR with
  resources and edges. Validated on the real tenant: 11 policies, 116
  edges, 75-violation unenforced-reachability inventory from report-only
  policies; 30-day replay against it ran with zero opening drift.
- `scme minimize` command wired into the CLI, and `minimize()` is now
  baseline-aware: on an environment that already violates (a report-only
  inventory), it reduces against newly opened violations instead of
collapsing to empty. First essentiality/minimize pass over the real
  baseline: 7 of 11 CA policies load-bearing, 4 report-only (no-ops to
disable); the heaviest active policy alone guards 29 reachability pairs.
- Pairwise interaction report (`scme pairs`, `scme/src/scme/pairs.py`):
  classifies a mutation set into load-bearing singles and pairs that open a
  violation only in combination, baseline-aware like minimize. Reproduces
  the membership g1+g2 pair and the baseline ca-mfa+rmm-access redundant
  pair. Over the real tenant's control-disable set: 7 load-bearing singles,
  0 interacting pairs - the 4 report-only policies are true no-ops, not
  hidden pairwise traps.
- Pluggable posture invariants (`scme invariants`, `scme/src/scme/invariants.py`,
  roadmap scme #2): a registry of (env, baseline) -> findings checks, run as a
  suite or individually. Three new invariants beyond protected_resources:
  admin_reachability (a required resource's declared admins must be able to
  reach it), separation_of_duties (no principal holds both an approval-gated
  and an execution-gated open path to a resource; approval edges are those
  guarded by workflow-class controls), and least_privilege (a principal's
  reachable permissions, the union of edge `grants` over unblocked traversals,
  must not exceed what it holds; stale entitlements and shadow access are
  both reported). Two optional IR fields carry least-privilege:
  `Principal.permissions` and `Edge.grants`, additive and backward-compatible
  (schema updated, conformance snapshots regenerated). The fixture
  `invariants.env.json` exercises all four; the real tenant baseline runs the
  suite clean (75 protected_resources findings, the other three no-op on the
  CA subset, which carries no admin_groups, workflow controls, or
  permissions).
- Delegated device-code login and read-only Graph fetches
  (`sdg/src/sdg/auth/entra.py`, `sdg entra-login`,
  `sdg entra-fetch-audit`, `sdg entra-fetch-ca`), validated against a
  real tenant with zero client data committed (adr/0006).
- Microsoft Entra audit adapter (`sdg/src/sdg/adapters/entra.py`,
  `sdg entra-import`), built from current public documentation (adr/0005):
  group membership and Conditional Access policy activities map onto
  principal and control events; everything else passthroughs onto the
  timeline; failed entries skipped; optional baseline awareness with
  cold-start downgrades.
- Principal and edge as first-class mutation/event targets in both tracks
  (adr/0004): group membership changes and reachability changes, revalidation
  after every change, conformance cases for both stories.
- sdg: alternative minimal revert sets, verified, reported with the chosen
  restore.
- `scripts/generate_conformance.py` regenerates the cross-track contract
  instead of hand-editing it.

## scme (Security Control Mutation Engine)

1. More control kinds: firewall rule sets, backup immutability variants,
   application permission scopes. (`conditional_access` landed 2026-12-23,
   adr/0007.) Each kind needs a registry entry in a module pack and a
   conformance case. (Landed 2026-12-23: `firewall`, `backup_immutability`,
   and `application_scopes` added to both tracks' registries with mutation
   ops, a fixture, and conformance cases; see Completed.)
2. More invariants beyond protected_resources: least-privilege (no principal
   holds more permissions than its role declares), segregation of duties
   (approval and execution paths disjoint), recovery independence (backup
   restore path does not depend on the primary path's controls).
   (Least-privilege, segregation-of-duties, and admin-reachability landed
   2026-12-23 as `scme invariants`, see Completed. Recovery independence was
   the last item: it added a `backup_of` link to the IR and the
   `recovery_independence` invariant, see Completed.)
3. Pairwise minimization: when single-disable essentiality shows a control is
   redundant alone, test it against each partner to find the pairs that
   matter. The membership story already shows pair behavior (g1+g2); make it
   a first-class report. (Landed 2026-12-23: `scme pairs`, see Completed.)
4. Mutation pack loading via entry points so community modules install
   without editing this repo. (Landed 2026-12-23: `scme.modules.discover_packs()`
   loads the `scme.packs` entry point group at import; a broken pack raises
   `RegistryError` naming it. adr/0010. See Completed.)
5. Provider adapters that export real environments into the IR: Microsoft
   Entra is done on the sdg side (`sdg/src/sdg/export/`, adr/0007); the
   built baseline loads directly into scme for mutation analysis. Still
   open: Windows security policies, firewall rule exports. (Firewall half
   landed 2026-12-23: `sdg/src/sdg/export/firewall.py` builds a baseline from
   a `Get-NetFirewallRule` export via `sdg firewall-build-baseline`, with a
   fixture and tests. Windows security policies still open. See Completed.)
6. YAML input once a YAML dependency is justified (see adr/0003).
   (Landed 2026-12-23: `scme.io.load_document` dispatches on the file suffix;
   `.yaml`/`.yml` uses pyyaml (optional extra `scme[yaml]`), `.json` stays
   stdlib-only. Environments and mutation packs both accept YAML and the IR is
   identical either way. adr/0009. See Completed.)

## sdg (Security Drift Genealogy)

1. More audit-log adapters: Group Policy reports and firewall config diffs,
   same contract as the Entra adapter (yield ChangeEvent objects; cite the
   verified doc sources in the module docstring).
2. Full Conditional Access evaluation: the `conditional_access` kind covers
   user/group scope and enforcement state. Still unmodeled: grant controls
   (block vs mfa vs compliant device), locations, platforms, and risk
   levels. Genealogy can say a policy flipped or re-scoped, not yet what it
   required beyond on/off.
3. Smarter joint-cause search: current enumeration caps at subset size 3.
   Replace with delta debugging on the apply side plus pairwise interaction
   detection for large histories. (Landed 2026-12-23: delta debugging via
   `ddmin_minimal_violation` for candidate sets over MAX_JOINT_CANDIDATES,
   see Completed. ddmin finds minimal subsets of any size and subsumes the
   pairwise pre-filter.)
4. Field-level revert for repeated changes to the same target: revert
   currently restores the whole baseline value of a principal or edge.
   (Landed 2026-12-23: `minimal_field_revert` plus a `narrower_field_revert`
   option in the restore plan; see Completed.)
5. Full lattice of minimal revert sets (current enumeration caps at subset
   size 2 over candidates). (Landed 2026-12-23: complete lattice via
   recursive exclusion for small candidate sets, greedy primary plus
   exclusion alternatives for large ones; see Completed.)
6. Temporal relationship graph: associate changes with identities, systems,
   and permissions across sources, not just target state.
7. Store replayed versions so blame can run against arbitrary historical
   windows, not only from a baseline.

## Cross-track

1. Integration without dependency: scme could replay sdg's reconstructed
   drift as a mutation history, or sdg could use scme's evaluator as a
   library. Decide after both stabilize; the conformance cases are the seam.
   (Landed 2026-12-23: `scripts/drift_bridge.py` converts an sdg ChangeEvent
   drift history into the scme mutations that reproduce it; its `verify` mode
   proves the two replays agree and a cross-track test pins it. The packages
   stay independent - the bridge lives at repo level and imports both. See
   Completed.)
2. Shared mutation/restore vocabulary: a revert of an sdg change and a
   reverse mutation in scme should mean the same thing. Define the mapping
   in an ADR before building it. The two fixture stories now mirror each
   other (same environment shape, same invariant), which makes this mapping
   concrete to write down. (Mapped in adr/0008, 2026-12-23: revert is
   baseline-relative, mutation is absolute, the baseline value is the bridge;
   conformance cases are the seam that enforces it. The integration landed as
   cross-track #1, `scripts/drift_bridge.py`, so this item is complete.)