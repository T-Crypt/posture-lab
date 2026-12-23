# scme - Security Control Mutation Engine

Mutation testing for defensive security architecture. Load a normalized
security environment (the posture/v0 IR), apply controlled weakenings
(mutations), and a deterministic evaluator reports:

- which protected resources become reachable and through which path,
- which controls were newly weakened on that path,
- the minimal subset of mutations that still produces the violation
  (delta debugging),
- per-control essentiality: disable each control alone and count violations.

This is not an attack simulator. It asks what happens when defensive controls
become weaker, individually and in combination.

## Usage

    python3 -m scme check <env.json>                    # baseline invariants
    python3 -m scme mutate --env <env.json> --mutations <mutations.json>
    python3 -m scme essential <env.json>                # control essentiality

Add `--json` to any command for machine-readable output. Exit codes: 0 clean,
1 violations found, 2 error.

Without installing: prefix with `PYTHONPATH=src`. After
`uv pip install -e .` the `scme` command is on PATH.

## Extending

Control kinds and mutation ops are registered packs in
`src/scme/modules/`. The registries (`EFFECTIVE_FOR`, `MUTATION_OPS`) are the
plugin surface. Semantics and the cross-track contract live in
`../docs/architecture.md` and `../schema/`.