# sdg - Security Drift Genealogy

Git blame for security posture. Replay administrative change events against a
baseline security environment, rebuild the state at every step, and answer:

- when did an invariant first break (`replay`),
- which individually benign administrative changes combined to break it
  (`blame`),
- what is the smallest set of reverts that restores the last secure state,
  verified clean, plus the alternative minimal sets (`restore-plan`).

Events target controls (`control:<id>`), principals (`principal:<id>`, group
membership), and edges (`edge:<id>`, reachability). See
`../docs/adr/0004-people-and-reachability-targets.md`.

v0 input is JSONL change events. Adapter modules for Entra audit logs,
Group Policy reports, and firewall config diffs are roadmap
(`../docs/roadmap.md`); the adapter contract is "yield ChangeEvent
objects", documented in `src/sdg/events.py`.

## Usage

    python3 -m sdg replay --env <env.json> --events <events.jsonl>
    python3 -m sdg blame --env <env.json> --events <events.jsonl>
    python3 -m sdg restore-plan --env <env.json> --events <events.jsonl>

Add `--json` to any command. Exit codes: 0 clean/informational, 1 violations
found, 2 error.

Without installing: prefix with `PYTHONPATH=src`. After
`uv pip install -e .` the `sdg` command is on PATH.

## Examples

- `examples/baseline.env.json` + `examples/audit.jsonl`: the core story.
  A temporary MFA exception plus a group grant; blame names the pair, and
  the restore report shows both single-change restores.
- `examples/membership.env.json` + `examples/audit-membership.jsonl`:
  people and reachability drift. An HR-synced group membership completes a
  breaking pair, and a later unguarded migration edge worsens it.

This package is independent of `scme`: same IR contract (`../schema/`),
same evaluator semantics, no shared code. See
`../docs/adr/0001-two-independent-tracks.md`.