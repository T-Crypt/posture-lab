# 1. Two independent tracks in one repo

Date: 2026-12-23

## Context

The brief recommends starting with the Security Control Mutation Engine and
giving Security Drift Genealogy its own independent research track. They solve
different problems: scme perturbs a security state forward to find which
weakenings break invariants; sdg reconstructs a security state backward to
find which administrative changes broke it. The brief warns they "could
eventually integrate without becoming dependent on each other."

## Decision

One repo, two packages (`scme/`, `sdg/`). Hard rules:

- No cross-package imports. Neither package may import the other.
- The contract between them is data, not code: the JSON Schema in `schema/`
  and the conformance cases in `schema/conformance/`, which both test suites
  execute.
- Each package keeps its own evaluator implementation. The duplication is
  deliberate and small; the conformance cases are what keep them in line.

## Consequences

Positive:

- Either track can be split into its own repo later by moving the directory
  and vendoring `schema/`. No code changes required.
- A semantic change in one track fails the other's suite immediately, so the
  two cannot silently drift apart.
- Researchers can fork or extend one track without touching the other.

Negative:

- The evaluator logic exists twice. Accepted: it is ~100 lines per track and
  the contract test makes divergence loud.
- Contributors must remember the no-import rule. Enforced in AGENTS.md and by
  the conformance suites.

## Alternatives considered

- Two separate repos from day one: stronger isolation, but the contract would
  have no enforcement mechanism until both repos had CI. One repo lets the
  conformance cases run together today.
- A shared core package both import: least duplication, but creates exactly
  the dependency the brief wants to avoid. Revisit only if the evaluator grows
  large enough that drift becomes the bigger risk.