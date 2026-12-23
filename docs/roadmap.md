# Roadmap

v0 is a working slice, not a product. Ordered by what unblocks the next
capability, per track.

## scme (Security Control Mutation Engine)

1. More control kinds: firewall rule sets, backup immutability variants,
   conditional access policy sets, application permission scopes. Each kind
   needs a registry entry in a module pack and a conformance case.
2. More invariants beyond protected_resources: least-privilege (no principal
   holds more permissions than its role declares), segregation of duties
   (approval and execution paths disjoint), recovery independence (backup
   restore path does not depend on the primary path's controls).
3. Pairwise minimization: when single-disable essentiality shows a control is
   redundant alone, test it against each partner to find the pairs that matter.
4. Mutation pack loading via entry points so community modules install
   without editing this repo.
5. Provider adapters that export real environments into the IR: Microsoft
   Entra (Conditional Access, group membership), Windows security policies,
   firewall rule exports. Adapters write IR; the engine stays provider-agnostic.
6. YAML input once a YAML dependency is justified (see adr/0003).

## sdg (Security Drift Genealogy)

1. Real audit-log adapters: Microsoft Entra audit logs first, then Group
   Policy reports and firewall config diffs. Each adapter emits ChangeEvent;
   replay and genealogy stay source-agnostic.
2. Edge and principal changes, not just control state. v0 events can only
   update control state; drift also happens when reachability edges and
   group memberships change.
3. Smarter joint-cause search: current enumeration caps at subset size 3.
   Replace with delta debugging on the apply side plus pairwise interaction
   detection for large histories.
4. Enumerate all minimal revert sets, not just one, so operators see the
   alternatives (revert the exception vs revert the group grant).
5. Temporal relationship graph: associate changes with identities, systems,
   and permissions across sources, not just control state.
6. Store replayed versions so blame can run against arbitrary historical
   windows, not only from a baseline.

## Cross-track

1. Integration without dependency: scme could replay sdg's reconstructed
   drift as a mutation history, or sdg could use scme's evaluator as a
   library. Decide after both stabilize; the conformance cases are the seam.
2. Shared mutation/restore vocabulary: a revert of an sdg change and a
   reverse mutation in scme should mean the same thing. Define the mapping
   in an ADR before building it.