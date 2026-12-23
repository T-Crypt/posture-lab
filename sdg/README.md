# sdg - Security Drift Genealogy

Git blame for security posture. Replay administrative change events against a
baseline security environment, rebuild the state at every step, and answer:

- when did an invariant first break (`replay`),
- which individually benign administrative changes combined to break it
  (`blame`),
- what is the smallest set of reverts that restores the last secure state,
  verified clean (`restore-plan`).

v0 input is JSONL change events targeting controls. Adapter modules for Entra
audit logs, Group Policy, and firewall configs are roadmap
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

This package is independent of `scme`: same IR contract (`../schema/`),
same evaluator semantics, no shared code. See
`../docs/adr/0001-two-independent-tracks.md`.