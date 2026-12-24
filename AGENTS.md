# AGENTS.md

Two-package research lab. `scme` (Security Control Mutation Engine) and `sdg`
(Security Drift Genealogy) are independent tracks in one repo.

## Rules that matter here

- **No cross-package imports.** `scme` must not import `sdg` and vice versa.
  The contract between them is `schema/security-environment.schema.json` plus
  the conformance cases in `schema/conformance/`. Both test suites run those
  cases. If you change evaluator semantics, change them in both packages and
  update the conformance cases in the same commit.
- **Zero runtime dependencies (core).** Core code is stdlib only (Python 3.11+).
  Dev deps are pytest and ruff. The one optional extra is pyyaml for YAML input
  (adr/0009). Add a runtime dep only with a reason in an ADR.
- **Determinism everywhere.** Stable ordering (file order, then `ts` then `id`
  for events), no randomness, no clocks in logic. Reports must be diffable.
- **Purity.** Mutations and event replay return new environments; the input
  environment is never mutated in place.
- Fixtures are JSON. The schema is the file format contract; scme also reads
  optional YAML input (adr/0009), which loads to the same JSON-defined IR.
- **Tenant test data never enters git** (adr/0006). Fetches land in
  `.tenant-data/` (gitignored); tokens cache in `~/.cache/posture-lab/`
  (0600, outside the repo). Tests run against injected fakes only. Reports
  and commits quote counts and product vocabulary only, never client
  identifiers.

## Build / test

    python3 -m pytest            # from repo root, runs both suites, no install needed
    ruff check scme sdg          # lint both packages

Per package, after `uv pip install -e scme` (or `sdg`): `pytest -q` inside the
package directory, console commands `scme` and `sdg`.

## Adding things

- Control kind or mutation op: register in `scme/src/scme/modules/core.py` or
  a sibling pack module imported from `scme/src/scme/modules/__init__.py`.
  Add the matching evaluator branch in `sdg/src/sdg/evaluate.py` and a
  conformance case if it changes evaluation semantics.
- Mutation/event targets: three kinds exist (adr/0004) - control, principal
  (group membership), edge (reachability). scme registers principal ops via
  `register_principal_op` and env ops via `register_env_op`; sdg validates
  target kinds and operations in `events.py` and dispatches in `replay.py`.
  Keep both tracks' target semantics identical.
- Invariant: new function in the evaluator plus a conformance case.
- Audit-log adapter (sdg): new module under `sdg/src/sdg/adapters/`, must
  emit `ChangeEvent` objects; replay and genealogy stay source-agnostic.
  Cite the verified documentation sources (URL plus retrieval date) in the
  module docstring; build data shapes from current public docs, never from
  memory.
- Delegated auth (sdg): `sdg/src/sdg/auth/entra.py` (adr/0006). Device-code
  login and read-only Graph fetches stay stdlib-only; keep tokens and tenant
  data out of the repo.
- Environment fixtures: `*/examples/`. Keep them small enough to read in one
  sitting and to assert exact violation counts on.
- Conformance cases: regenerate with
  `PYTHONPATH=scme/src python3 scripts/generate_conformance.py`; do not
  hand-edit the JSON.

## Conventions

- Exit codes: 0 clean/informational, 1 violations found, 2 usage or parse
  error. Both CLIs follow this.
- No AI attribution in commits, docs, or code comments.
- Docs are plain markdown, short sentences, no em dashes.