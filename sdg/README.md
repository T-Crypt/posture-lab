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

v0 input is JSONL change events, or a Microsoft Entra audit export converted
with `sdg entra-import` (Graph response JSON or JSONL; see
`../docs/adr/0005-entra-adapter-and-passthrough.md` for the verified schema
sources and the mapping). Group Policy and firewall adapters are roadmap
(`../docs/roadmap.md`); the adapter contract is "yield ChangeEvent
objects", documented in `src/sdg/events.py` and `src/sdg/adapters/`.

## Usage

    python3 -m sdg replay --env <env.json> --events <events.jsonl>
    python3 -m sdg blame --env <env.json> --events <events.jsonl>
    python3 -m sdg restore-plan --env <env.json> --events <events.jsonl>
    python3 -m sdg entra-import --input <export.json> [--baseline <env.json>] --out <events.jsonl>
    python3 -m sdg firewall-build-baseline --input <rules.json> [--profiles <profiles.json>] --out <env.json>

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
- `examples/entra-export.json` + `examples/entra-lab.env.json`: a Graph
  audit export (CA policy lifecycle, group membership, failed and unmapped
  entries). `entra-import` converts it, `replay` shows the CA policy being
  disabled as the first break, `blame` names the restore.
- `examples/firewall-rules.json`: a Windows Firewall rule export.
  `firewall-build-baseline` builds a one-control environment; the export names
  mechanisms, not topology, so merge it into a baseline that carries edges.

This package is independent of `scme`: same IR contract (`../schema/`),
same evaluator semantics, no shared code. See
`../docs/adr/0001-two-independent-tracks.md`.