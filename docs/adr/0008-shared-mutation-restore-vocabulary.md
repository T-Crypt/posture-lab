# 8. Shared mutation/restore vocabulary

Date: 2026-12-23

## Context

Both tracks can undo a change, by different names. sdg reverts a change
event by restoring that event's target to its baseline value
(`genealogy._revert`); scme applies a reverse mutation, an absolute state
transform. Roadmap cross-track #2 asks that a revert of an sdg change and a
reverse mutation in scme mean the same thing, defined before any integration
is built. The two fixture stories now mirror each other (same environment
shape, same invariant, adr/0004), which makes the mapping concrete to write
down.

## Decision

Revert is baseline-relative; mutation is absolute. The bridge between them
is the baseline value of the target. For a change applied to a baseline, the
scme inverse of a change is the mutation that restores the change's target to
its baseline value, and the two undos are equivalent when the shared
evaluator reports the same violations on the result.

Vocabulary mapping (forward change -> sdg revert -> scme inverse):

| Target | sdg forward op | sdg revert | scme forward op | scme inverse |
|---|---|---|---|---|
| control state | state update | `set_state` = baseline state | `disable` / `set_state` / list ops | `set_state` = baseline state |
| principal membership | `add_group` | restore baseline groups | `add_group` | `remove_group` (the added group) |
| principal membership | `remove_group` | restore baseline groups | `remove_group` | `add_group` (the removed group) |
| principal membership | `update` (full replace) | restore baseline groups | membership diff | `add_group`/`remove_group` to reach the baseline set |
| edge | `create` | remove the edge | `add_edge` | `remove_edge` |
| edge | `delete` | restore the edge | `remove_edge` | `add_edge` with the baseline spec |
| audit passthrough | none (adr/0005) | no-op | none | none |

Rules that make the mapping well-defined:

- The canonical control inverse is `set_state` to the baseline state dict.
  Specific ops have narrower inverses (`disable` -> re-enable the primary
  flag, `add_exception` -> drop that exception), but `set_state` = baseline
  is always correct and is what revert does, so it is the reference mapping.
- Revert is target-granular: it restores the whole baseline value of a
  target (every group, the entire state dict, the entire edge). A scme
  inverse may be more surgical (remove one group). The vocabulary defines
  target-granular equivalence; field-level revert is roadmap sdg #4.
- A change whose target did not exist in the baseline reverts by removal
  (`remove_edge`, drop the control/principal); a change that deleted a
  baseline target reverts by restoration (`add_edge` with the baseline spec).

## Conformance seam

The mapping is enforced, not just documented, through the shared conformance
cases. The mirrored fixture stories are the test: for each story, sdg's
minimal revert set and scme's reverse-mutation set, applied to the same
mutated environment, must produce environments the shared evaluator treats as
equivalent - identical violations, and clean when the story's invariant was
the thing under test. `scripts/generate_conformance.py` is the place to add
the cross-check case once both sides are wired to it.

## Consequences

- Integration (cross-track #1) can treat an sdg revert and a scme reverse
  mutation as interchangeable at the target granularity above, so scme can
  replay sdg's reconstructed drift as a mutation history and sdg can adopt
  scme's evaluator as a library without redefining undo semantics.
- The mapping is a design contract only; no cross-track code imports the
  other yet (adr/0001). Building the integration stays a separate step,
  decided after both tracks stabilize.
- Known gap carried forward: sdg revert restores whole-target baseline
  values, so a revert of an `update` that changed several groups at once
  restores all of them, not only the field that broke the invariant. Field-
  level revert (sdg #4) would tighten the inverse to match.

## Update (2026-12-23)

The carried gap is closed. `minimal_field_revert` (roadmap sdg #4) splits one
event into its individually revertible fields and returns the smallest subset
whose revert to baseline cleans the break, so the inverse is now field-level
where an event touched more than one field. The restore plan reports it as a
`narrower_field_revert` option next to the whole-target revert. The mapping
above is unchanged: field-level revert is still baseline-relative, and the
whole-target revert remains the reference equivalence for the conformance
seam.

## Update (2026-12-23, integration landed)

Cross-track #1 is built as `scripts/drift_bridge.py`. It converts an sdg
ChangeEvent drift history into the scme mutations that reproduce it: control
updates become `replace_state` (the exact counterpart to sdg's whole-state
replace), principal group changes map to the same add/remove_group ops, and
edge create/delete map to add_edge/remove_edge. Its `verify` mode replays a
drift both ways and asserts the two environments are equal, which is the
mapping above made executable. The bridge lives at repo level and imports both
packages, so neither package depends on the other (adr/0001 holds).