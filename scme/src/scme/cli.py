"""Command line interface.

Commands:
    scme check <env>                          baseline invariants
    scme mutate --env <env> --mutations <f>   apply mutations, report violations
    scme essential <env>                      per-control essentiality

Exit codes: 0 clean/informational, 1 violations found, 2 error.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from scme import __version__
from scme.essential import essentiality
from scme.evaluator import report
from scme.minimize import minimize
from scme.model import ModelError, SecurityEnvironment
from scme.modules import RegistryError
from scme.mutations import apply_mutations, load_mutations


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scme",
        description="Security Control Mutation Engine: mutation testing for defensive architecture.",
    )
    parser.add_argument("--version", action="version", version=f"scme {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="evaluate baseline invariants")
    p_check.add_argument("env", help="path to a SecurityEnvironment JSON file")
    p_check.add_argument("--json", action="store_true", help="machine-readable output")
    p_check.set_defaults(func=_cmd_check)

    p_mutate = sub.add_parser("mutate", help="apply a mutation set and report violations")
    p_mutate.add_argument("--env", required=True, help="path to a SecurityEnvironment JSON file")
    p_mutate.add_argument("--mutations", required=True, help="path to a mutation set JSON file")
    p_mutate.add_argument("--json", action="store_true", help="machine-readable output")
    p_mutate.set_defaults(func=_cmd_mutate)

    p_essential = sub.add_parser("essential", help="per-control essentiality report")
    p_essential.add_argument("env", help="path to a SecurityEnvironment JSON file")
    p_essential.add_argument("--json", action="store_true", help="machine-readable output")
    p_essential.set_defaults(func=_cmd_essential)

    return parser


def _emit(payload: dict[str, Any], as_json: bool, human: str) -> None:
    if as_json:
        print(json.dumps(payload, indent=2))
    else:
        print(human)


def _cmd_check(args: argparse.Namespace) -> int:
    env = SecurityEnvironment.load(args.env)
    result = report(env)
    stats = result["stats"]
    human = (
        f"environment: {stats['environment']} ({stats['provider']})\n"
        f"principals: {stats['principals']}  resources: {stats['resources']}  "
        f"controls: {stats['controls']}  edges: {stats['edges']}\n"
        f"invariants: {'OK' if result['ok'] else 'VIOLATED'} "
        f"({len(result['violations'])} violations)"
    )
    _emit(result, args.json, human)
    return 0 if result["ok"] else 1


def _cmd_mutate(args: argparse.Namespace) -> int:
    env = SecurityEnvironment.load(args.env)
    mutations = load_mutations(args.mutations)
    mutated = apply_mutations(env, mutations)
    result = report(mutated, baseline=env)

    per_mutation = {}
    for mutation in mutations:
        per_mutation[mutation.label] = len(
            report(apply_mutations(env, [mutation]), baseline=env)["violations"]
        )
    minimal = minimize(env, mutations)

    payload = {
        "environment": result["stats"]["environment"],
        "mutations": [m.label for m in mutations],
        "violations": result["violations"],
        "violations_per_mutation": per_mutation,
        "minimal_violating_subset": [m.label for m in minimal],
    }

    lines = [
        f"environment: {result['stats']['environment']}",
        f"mutations: {len(mutations)} ({' '.join(m.label for m in mutations)})",
        f"violations: {len(result['violations'])}",
    ]
    for violation in result["violations"]:
        path = " -> ".join(violation["path"])
        weakened = ""
        if violation.get("weakened_controls"):
            weakened = f" | newly weakened: {', '.join(violation['weakened_controls'])}"
        lines.append(f"  {violation['principal']} -> {violation['resource']} via {path}{weakened}")
    lines.append(f"minimal violating subset: {' '.join(m.label for m in minimal)}")

    _emit(payload, args.json, "\n".join(lines))
    return 1 if result["violations"] else 0


def _cmd_essential(args: argparse.Namespace) -> int:
    env = SecurityEnvironment.load(args.env)
    rows = essentiality(env)
    payload = {
        "environment": env.meta.get("name"),
        "note": "single-disable metric; pairwise interactions are the mutate command's job",
        "controls": rows,
    }
    lines = [f"{'control':<20} {'class':<16} {'kind':<20} {'disabled':>9}  load-bearing"]
    for row in rows:
        disabled = "-" if row["violations_when_disabled"] is None else str(row["violations_when_disabled"])
        bearing = "-" if row["load_bearing"] is None else ("yes" if row["load_bearing"] else "no")
        lines.append(
            f"{row['control']:<20} {row['class']:<16} {row['kind']:<20} {disabled:>9}  {bearing}"
        )
    _emit(payload, args.json, "\n".join(lines))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (ModelError, RegistryError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2