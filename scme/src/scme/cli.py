"""Command line interface.

Commands:
    scme check <env>                          baseline invariants
    scme mutate --env <env> --mutations <f>   apply mutations, report violations
    scme essential <env>                      per-control essentiality
    scme minimize <env>                       minimal disable-set that still violates
    scme pairs <env> [--mutations <f>]        interactions: pairs that matter only together
    scme invariants <env> [--invariant NAME]  full posture invariant suite

Exit codes: 0 clean/informational, 1 violations found, 2 error.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from scme import __version__
from scme.essential import essentiality
from scme.evaluator import evaluate, report
from scme.invariants import INVARIANTS, report_invariants
from scme.minimize import minimize, violation_key
from scme.model import ModelError, SecurityEnvironment
from scme.modules import RegistryError
from scme.mutations import Mutation, apply_mutations, load_mutations
from scme.pairs import pairwise_interactions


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

    p_minimize = sub.add_parser(
        "minimize", help="minimal disable-set whose removal still violates"
    )
    p_minimize.add_argument("env", help="path to a SecurityEnvironment JSON file")
    p_minimize.add_argument("--json", action="store_true", help="machine-readable output")
    p_minimize.set_defaults(func=_cmd_minimize)

    p_pairs = sub.add_parser(
        "pairs", help="interacting pairs: changes that matter only together"
    )
    p_pairs.add_argument("env", help="path to a SecurityEnvironment JSON file")
    p_pairs.add_argument(
        "--mutations",
        help="mutation set to analyze; default: disable every control",
    )
    p_pairs.add_argument("--json", action="store_true", help="machine-readable output")
    p_pairs.set_defaults(func=_cmd_pairs)

    p_inv = sub.add_parser("invariants", help="full posture invariant suite")
    p_inv.add_argument("env", help="path to a SecurityEnvironment JSON file")
    p_inv.add_argument(
        "--invariant",
        action="append",
        dest="invariants",
        help=f"run only this invariant (repeatable); available: {', '.join(sorted(INVARIANTS))}",
    )
    p_inv.add_argument("--json", action="store_true", help="machine-readable output")
    p_inv.set_defaults(func=_cmd_invariants)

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


def _cmd_minimize(args: argparse.Namespace) -> int:
    env = SecurityEnvironment.load(args.env)
    mutations = [
        Mutation(
            target=control.id,
            target_kind="control",
            op="disable",
            args={},
            id=f"disable {control.id}",
        )
        for control in sorted(env.controls, key=lambda c: c.id)
    ]
    # Baseline-aware: an environment that already violates (report-only
    # reachability inventory, adr/0007) minimizes against newly opened
    # violations, not its pre-existing state.
    minimal = minimize(env, mutations, baseline=env)
    if not minimal:
        _emit(
            {
                "environment": env.meta.get("name"),
                "minimal_violating_subset": [],
                "note": "disabling every control opens no violation beyond the baseline",
            },
            args.json,
            "disabling every control opens no violation beyond the baseline; "
            "no control is essential",
        )
        return 0

    base_keys = {violation_key(v) for v in evaluate(env)}
    mutated = apply_mutations(env, minimal)
    new_violations = [
        v.to_dict() for v in evaluate(mutated) if violation_key(v) not in base_keys
    ]
    payload = {
        "environment": env.meta.get("name"),
        "full_set_size": len(mutations),
        "minimal_violating_subset": [m.label for m in minimal],
        "new_violations_at_minimal_set": len(new_violations),
        "violations": new_violations,
    }
    lines = [
        f"environment: {env.meta.get('name')}",
        f"full disable-set: {len(mutations)} controls",
        f"minimal violating subset: {len(minimal)} controls",
    ]
    for m in minimal:
        lines.append(f"  {m.label}")
    lines.append(f"new violations beyond baseline at that set: {len(new_violations)}")
    _emit(payload, args.json, "\n".join(lines))
    return 0


def _cmd_pairs(args: argparse.Namespace) -> int:
    env = SecurityEnvironment.load(args.env)
    if args.mutations:
        mutations = load_mutations(args.mutations)
        source = args.mutations
    else:
        mutations = [
            Mutation(
                target=control.id,
                target_kind="control",
                op="disable",
                args={},
                id=f"disable {control.id}",
            )
            for control in sorted(env.controls, key=lambda c: c.id)
        ]
        source = "full control-disable set"

    # env is the baseline: report pairs that open violations beyond what the
    # environment already carries (same rule as minimize, adr/0007).
    result = pairwise_interactions(env, mutations, baseline=env)

    payload = {
        "environment": env.meta.get("name"),
        "source": source,
        "mutation_count": len(mutations),
        "baseline_violations": result["baseline_violations"],
        "singles": result["singles"],
        "interacting_pairs": result["interacting_pairs"],
    }
    lines = [
        f"environment: {env.meta.get('name')}",
        f"analyzed: {len(mutations)} mutations ({source})",
        f"baseline violations: {result['baseline_violations']}",
        f"load-bearing alone: {len(result['singles'])}",
    ]
    for label in result["singles"]:
        lines.append(f"  {label}")
    lines.append(f"interacting pairs (matter only together): {len(result['interacting_pairs'])}")
    for pair in result["interacting_pairs"]:
        tag = "both-clean" if pair["both_clean"] else "with-a-load-bearing"
        first, second = pair["mutations"]
        lines.append(f"  {first} + {second} [{tag}] -> {len(pair['violations'])} new violation(s)")
        for v in pair["violations"]:
            lines.append(f"      {v['principal']} -> {v['resource']} via {' -> '.join(v['path'])}")
    _emit(payload, args.json, "\n".join(lines))
    return 0


def _cmd_invariants(args: argparse.Namespace) -> int:
    env = SecurityEnvironment.load(args.env)
    result = report_invariants(env, names=args.invariants)
    payload = dict(result)
    lines = [
        f"environment: {result['environment']}",
        f"invariants run: {', '.join(result['invariants_run'])}",
        f"findings: {len(result['findings'])} ({'OK' if result['ok'] else 'VIOLATED'})",
    ]
    for name, count in sorted(result["counts_by_invariant"].items()):
        lines.append(f"  {name}: {count}")
    for f in result["findings"]:
        lines.append(f"  [{f['invariant']}] {f['detail']}")
    _emit(payload, args.json, "\n".join(lines))
    return 0 if result["ok"] else 1


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (ModelError, RegistryError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2