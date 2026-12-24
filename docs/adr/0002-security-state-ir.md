# 2. JSON-based Security Environment IR, versioned as posture/v0

Date: 2026-12-23

## Context

Both tracks need a normalized, provider-agnostic representation of security
state: principals, resources, controls, and the reachability edges between
them, with each control carrying free-form state and a kind that selects its
evaluation semantics. The brief requires the engine to be provider-agnostic
from the beginning (Entra, Windows policies, firewall rules, and later
sources all reduce to this representation).

## Decision

- A single IR, versioned `posture/v0`, described by
  `schema/security-environment.schema.json` (JSON Schema draft 2020-12).
- JSON is the only file format. No YAML in v0.
- Controls carry `class` (broad category) and `kind` (evaluator semantics).
  New semantics are added as new kinds; old kinds keep their meaning.
- Edge `requires` lists control ids. An edge is blocked when at least one
  required control is effective. This models "two independent protections"
  directly and is the core of the mutation story.
- Validation is structural (unique ids, resolvable references) at load time;
  kind semantics are checked at evaluation time so unknown kinds are loud.

## Consequences

Positive:

- JSON parses with the standard library, keeping the zero-dependency rule.
- One schema file is an easy contract to review, version, and test against.
- The `class`/`kind` split lets community packs add semantics without
  touching the schema's shape.

Negative:

- JSON is verbose for humans editing environments by hand. YAML is the likely
  v1 input format; that needs a dependency decision (see adr/0003).
- Free-form control `state` is only checked by kind functions, so a bad state
  surfaces at evaluation, not at load. Accepted for v0; a per-kind state
  schema is a roadmap item.

## Update (2026-12-23)

adr/0009 landed the YAML the "likely v1" note predicted, as an optional input
in v0: `scme.io.load_document` parses `.yaml`/`.yml` with pyyaml (an optional
extra) and `.json` stays stdlib. The IR is still JSON-defined - the schema is
the contract - and a YAML document loads to the same `posture/v0` IR, so the
decision here holds. adr/0009 supersedes only the "no YAML in v0" line.