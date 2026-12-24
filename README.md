<p align="center">
  <img src="assets/social-preview.svg" alt="posture-lab: mutation testing and drift genealogy for security posture">
</p>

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

The tracks live in one repo and share no code; neither package imports the
other. Their contract is the JSON Schema in `schema/` plus the conformance
cases in `schema/conformance/`, which both test suites execute.
`scripts/drift_bridge.py` converts an sdg ChangeEvent drift history into scme
mutations, so mutation analysis can run over real drift without either package
depending on the other. Rationale:
`docs/adr/0001-two-independent-tracks.md`.

Status: v0.1.0, the initial public release (2026-12-23). Python 3.11+,
stdlib-only core; the one optional extra is pyyaml for YAML input
(adr/0009). What is done and what is next: `docs/roadmap.md`; release notes
in `CHANGELOG.md`.

## Quickstart

Run both test suites from the repo root; nothing to install:

    python3 -m pytest

Try the engines against the bundled examples:

    PYTHONPATH=scme/src python3 -m scme check scme/examples/baseline.env.json
    PYTHONPATH=scme/src python3 -m scme mutate --env scme/examples/baseline.env.json --mutations scme/examples/mutations.json
    PYTHONPATH=sdg/src python3 -m sdg blame --env sdg/examples/baseline.env.json --events sdg/examples/audit.jsonl

`--help` on either CLI lists its full command set. sdg can also fetch a real
tenant read-only (device-code login; data lands in gitignored `.tenant-data/`,
adr/0006): `entra-login`, `entra-fetch-audit`, `entra-fetch-ca`,
`entra-fetch-group-members`, `entra-import`, `entra-build-baseline`. For a
Windows host, `firewall-build-baseline` turns a firewall rule export into a
baseline; the secedit and group-policy adapters are open roadmap items.

Install a package editable when you want the `scme` / `sdg` commands on PATH:

    uv pip install -e scme
    uv pip install -e sdg

## Layout

    assets/                      social preview banner (SVG source and PNG)
    schema/                      IR JSON Schema and cross-track conformance cases
    scripts/                     conformance generator, cross-track drift bridge
    scme/                        Security Control Mutation Engine (src, tests, examples)
    sdg/                         Security Drift Genealogy (src, tests, examples)
    docs/vision.md               the six candidate projects and what we build first
    docs/architecture.md         IR semantics, evaluator rules, registries, CLI contract
    docs/roadmap.md              what is done and what is next, per track
    docs/adr/                    decision records

## Where things go

- New mutation operators or control kinds: `scme/src/scme/modules/`. The
  registries there are the plugin surface; see the module docstring.
- New audit-log adapters: `sdg/src/sdg/adapters/`, one module per source. The
  adapter contract is "yield ChangeEvent objects"; see `sdg/src/sdg/events.py`.
- New baseline builders from exported data: `sdg/src/sdg/export/`, one module
  per source format; `entra.py` and `firewall.py` live there.
- Contract changes: edit `schema/`, regenerate the conformance cases with
  `scripts/generate_conformance.py`, and run both test suites. Both suites
  execute the same conformance cases; that is how the tracks stay aligned.