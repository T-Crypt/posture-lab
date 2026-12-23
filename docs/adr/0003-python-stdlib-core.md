# 3. Python 3.11+ with a stdlib-only core

Date: 2026-12-23

## Context

The scaffold must run for researchers and engineers without a heavy setup, and
the core logic (graph search, delta debugging, event replay) is small. The lab
convention for tooling repos is zero runtime dependencies with pytest and ruff
as dev deps.

## Decision

- Python 3.11 or newer. Stdlib only in core code: `dataclasses`, `json`,
  `argparse`, `pathlib`, `copy`, `itertools`.
- Dev dependencies: pytest and ruff, pinned per package in each pyproject.
- No CLI framework (argparse), no validation library (hand-rolled structural
  validation), no YAML, no pydantic in v0.
- Each package is independently installable (`uv pip install -e scme`) and
  also runnable from a checkout via `PYTHONPATH=<pkg>/src`.

## Consequences

Positive:

- `python3 -m pytest` at the repo root works with no install and no network.
- No supply chain to audit for the core; researchers can read every line.
- The engine is easy to embed in scripts or notebooks.

Negative:

- Hand-rolled validation is less expressive than a schema library. Accepted;
  the structural checks cover the failure modes that matter (dangling
  references, duplicate ids).
- argparse output is plainer than a rich-based CLI. Accepted; `--json` is the
  machine interface and humans read the plain tables.
- If a real need appears (YAML input, faster graph search, richer validation),
  add the dependency in a new ADR rather than by accretion.