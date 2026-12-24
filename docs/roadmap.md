# Roadmap

v0 is a working slice, not a product. Ordered by what unblocks the next
capability, per track.

## Completed 2026-12-23 (post-scaffold)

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
   conditional access policy sets, application permission scopes. Each kind
   needs a registry entry in a module pack and a conformance case.
2. More invariants beyond protected_resources: least-privilege (no principal
   holds more permissions than its role declares), segregation of duties
   (approval and execution paths disjoint), recovery independence (backup
   restore path does not depend on the primary path's controls).
3. Pairwise minimization: when single-disable essentiality shows a control is
   redundant alone, test it against each partner to find the pairs that
   matter. The membership story already shows pair behavior (g1+g2); make it
   a first-class report.
4. Mutation pack loading via entry points so community modules install
   without editing this repo.
5. Provider adapters that export real environments into the IR: Microsoft
   Entra (Conditional Access, group membership), Windows security policies,
   firewall rule exports. Adapters write IR; the engine stays provider-agnostic.
6. YAML input once a YAML dependency is justified (see adr/0003).

## sdg (Security Drift Genealogy)

1. More audit-log adapters: Group Policy reports and firewall config diffs,
   same contract as the Entra adapter (yield ChangeEvent objects; cite the
   verified doc sources in the module docstring). Also a tenant export
   builder that turns current Entra state (CA policies, group memberships)
   into a baseline IR, which removes the cold-start need for downgrades.
2. Full Conditional Access policy kind: replace the on/off projection with a
   kind that evaluates conditions and grant controls, so genealogy can say
   what a policy required, not just that it flipped.
3. Smarter joint-cause search: current enumeration caps at subset size 3.
   Replace with delta debugging on the apply side plus pairwise interaction
   detection for large histories.
4. Field-level revert for repeated changes to the same target: revert
   currently restores the whole baseline value of a principal or edge.
5. Full lattice of minimal revert sets (current enumeration caps at subset
   size 2 over candidates).
6. Temporal relationship graph: associate changes with identities, systems,
   and permissions across sources, not just target state.
7. Store replayed versions so blame can run against arbitrary historical
   windows, not only from a baseline.

## Cross-track

1. Integration without dependency: scme could replay sdg's reconstructed
   drift as a mutation history, or sdg could use scme's evaluator as a
   library. Decide after both stabilize; the conformance cases are the seam.
2. Shared mutation/restore vocabulary: a revert of an sdg change and a
   reverse mutation in scme should mean the same thing. Define the mapping
   in an ADR before building it. The two fixture stories now mirror each
   other (same environment shape, same invariant), which makes this mapping
   concrete to write down.