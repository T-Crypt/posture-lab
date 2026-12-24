# posture-lab

Research lab for security posture: two independent tracks that model and
perturb the state of an organization's defensive controls.

- **scme** - Security Control Mutation Engine. Mutation testing for defensive
  architecture: load a normalized security state, apply controlled weakenings,
  and a deterministic evaluator reports which invariants break and which
  combination of mutations caused it.
- **sdg** - Security Drift Genealogy. Git blame for security posture: replay
  administrative change events, find the first transition that broke an
  invariant, and name the smallest set of individually benign changes that
  created the exposure.

The tracks live in one repo and share no code. Neither package imports the
other. Their contract is the JSON Schema in `schema/` plus the conformance
cases in `schema/conformance/`, which both test suites execute. Rationale:
`docs/adr/0001-two-independent-tracks.md`.

## Quickstart

Python 3.11 or newer. Zero runtime dependencies. Nothing to install for the
tests:

    python3 -m pytest

Run the engines against the bundled examples:

    PYTHONPATH=scme/src python3 -m scme check scme/examples/baseline.env.json
    PYTHONPATH=scme/src python3 -m scme mutate --env scme/examples/baseline.env.json --mutations scme/examples/mutations.json
    PYTHONPATH=scme/src python3 -m scme essential scme/examples/baseline.env.json
    PYTHONPATH=scme/src python3 -m scme minimize scme/examples/baseline.env.json
    PYTHONPATH=scme/src python3 -m scme pairs scme/examples/membership.env.json --mutations scme/examples/membership.mutations.json
    PYTHONPATH=scme/src python3 -m scme invariants scme/examples/invariants.env.json

    PYTHONPATH=sdg/src python3 -m sdg replay --env sdg/examples/baseline.env.json --events sdg/examples/audit.jsonl
    PYTHONPATH=sdg/src python3 -m sdg blame --env sdg/examples/baseline.env.json --events sdg/examples/audit.jsonl
    PYTHONPATH=sdg/src python3 -m sdg restore-plan --env sdg/examples/baseline.env.json --events sdg/examples/audit.jsonl

Real tenant testing (device-code login, read-only fetches; data lands in
gitignored `.tenant-data/`, tokens in `~/.cache/posture-lab/`, adr/0006):

    PYTHONPATH=sdg/src python3 -m sdg entra-login
    PYTHONPATH=sdg/src python3 -m sdg entra-fetch-audit --days 30 --out .tenant-data/audit-real.json
    PYTHONPATH=sdg/src python3 -m sdg entra-fetch-ca --out .tenant-data/ca-real.json
    PYTHONPATH=sdg/src python3 -m sdg entra-fetch-group-members --ca .tenant-data/ca-real.json --out .tenant-data/group-members-real.json
    PYTHONPATH=sdg/src python3 -m sdg entra-import --input .tenant-data/audit-real.json --out .tenant-data/events-real.jsonl
    PYTHONPATH=sdg/src python3 -m sdg entra-build-baseline --ca .tenant-data/ca-real.json --group-members .tenant-data/group-members-real.json --out .tenant-data/baseline-real.json

The built baseline models Conditional Access scope as guarded edges
(adr/0007), so `replay` and `blame` over the fetched history evaluate real
CA drift instead of running clean by construction.

Install a package editable when you want the `scme` / `sdg` commands on PATH:

    uv pip install -e scme
    uv pip install -e sdg

## Layout

    schema/                      IR JSON Schema and cross-track conformance cases
    scripts/                     conformance case generator
    scme/                        Security Control Mutation Engine (src, tests, examples)
    sdg/                         Security Drift Genealogy (src, tests, examples)
    docs/vision.md               the six candidate projects and what we build first
    docs/architecture.md         IR semantics, evaluator rules, registries, CLI contract
    docs/roadmap.md              next steps per track
    docs/adr/                    decision records

## Where things go

- New mutation operators or control kinds: `scme/src/scme/modules/`. The
  registries there are the plugin surface; see the module docstring.
- New audit-log adapters: `sdg/src/sdg/`, one module per source. The adapter
  contract is "yield ChangeEvent objects"; see `sdg/src/sdg/events.py`.
- Contract changes: edit `schema/`, then both test suites. The conformance
  cases are the alignment mechanism between the tracks, not copy-paste.