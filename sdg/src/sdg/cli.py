"""Command line interface.

Commands:
    sdg replay --env <env> --events <events>          timeline with per-version status
    sdg blame --env <env> --events <events>           first break, joint causes, restore
    sdg restore-plan --env <env> --events <events>    revert steps plus verification
    sdg entra-import --input <export> [--baseline <env>] [--out <events>]
                                                       convert Entra audit exports to events

Exit codes: 0 clean/informational, 1 violations found, 2 error.
replay: 1 when any version is dirty. blame: 1 when a break is found.
restore-plan: 1 when verification is dirty.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from sdg import __version__
from sdg.adapters.entra import adapt_export
from sdg.events import ChangeEvent, EventError, load_jsonl
from sdg.genealogy import analyze
from sdg.model import DriftError, SecurityEnvironment
from sdg.replay import ReplayError, replay


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sdg",
        description="Security Drift Genealogy: which administrative changes broke the invariant.",
    )
    parser.add_argument("--version", action="version", version=f"sdg {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    for name, func, help_text in (
        ("replay", _cmd_replay, "replay events and show per-version invariant status"),
        ("blame", _cmd_blame, "first break, joint causes, and minimal restore"),
        ("restore-plan", _cmd_restore_plan, "revert steps plus verification"),
    ):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--env", required=True, help="path to a SecurityEnvironment JSON file")
        p.add_argument("--events", required=True, help="path to a JSONL event file")
        p.add_argument("--json", action="store_true", help="machine-readable output")
        p.set_defaults(func=func)

    p_import = sub.add_parser(
        "entra-import",
        help="convert a Microsoft Entra audit export into normalized events",
    )
    p_import.add_argument("--input", required=True, help="Graph response JSON or JSONL audit entries")
    p_import.add_argument(
        "--baseline",
        help="optional SecurityEnvironment JSON; targets missing from it are downgraded to passthrough",
    )
    p_import.add_argument("--out", help="write events here as JSONL; otherwise events go to stdout")
    p_import.add_argument("--json", action="store_true", help="machine-readable summary")
    p_import.set_defaults(func=_cmd_entra_import)

    return parser


def _emit(payload: dict[str, Any], as_json: bool, human: str) -> None:
    if as_json:
        print(json.dumps(payload, indent=2))
    else:
        print(human)


def _violation_line(violation: dict[str, Any]) -> str:
    return f"{violation['principal']} -> {violation['resource']} via {' -> '.join(violation['path'])}"


def _load(args: argparse.Namespace):
    env = SecurityEnvironment.load(args.env)
    events = load_jsonl(args.events)
    return env, events


def _cmd_replay(args: argparse.Namespace) -> int:
    env, events = _load(args)
    versions = replay(env, events)
    payload = {
        "environment": env.meta.get("name"),
        "versions": [
            {
                "index": v.index,
                "event": v.event.id if v.event else None,
                "ts": v.event.ts if v.event else None,
                "actor": v.event.actor if v.event else None,
                "operation": v.event.operation if v.event else None,
                "target": v.event.target if v.event else None,
                "note": v.event.note if v.event else None,
                "broken": v.broken,
                "violations": v.violations,
            }
            for v in versions
        ],
    }
    lines = [f"environment: {env.meta.get('name')}"]
    for version in versions:
        if version.event is None:
            label = "baseline"
        else:
            label = f"{version.event.id} {version.event.ts} {version.event.actor} {version.event.operation} {version.event.target}"
        status = "clean" if not version.broken else f"BROKEN ({len(version.violations)})"
        lines.append(f"v{version.index}  {label:<70} {status}")
        for violation in version.violations:
            lines.append(f"      {_violation_line(violation)}")
    _emit(payload, args.json, "\n".join(lines))
    return 1 if any(v.broken for v in versions) else 0


def _cmd_blame(args: argparse.Namespace) -> int:
    env, events = _load(args)
    versions = replay(env, events)
    blame = analyze(versions)
    if blame.first_break is None:
        _emit({"first_break": None}, args.json, "no invariant violation in replayed history")
        return 0

    fb = blame.first_break
    lines = [
        f"baseline: {'clean' if not versions[0].violations else 'already dirty'}",
        f"first break: {fb['id']} {fb['ts']} {fb['actor']} {fb['operation']} {fb['target']}",
    ]
    for violation in fb["violations"]:
        lines.append(f"  violation: {_violation_line(violation)}")
    if blame.joint_causes:
        lines.append(
            f"joint causes ({len(blame.joint_causes)} set(s); individually benign, the combination breaks the invariant):"
        )
        for position, group in enumerate(blame.joint_causes, start=1):
            lines.append(f"  set {position}: {' + '.join(c['id'] for c in group)}")
            for change in group:
                lines.append(f"    {change['id']} {change['ts']} {change['actor']} {change['target']}")
                lines.append(f"      state: {_compact(change['state_before'])} -> {_compact(change['state_after'])}")
    benign = ", ".join(
        f"{eid} {'clean' if count == 0 else f'{count} violation(s)'}"
        for eid, count in blame.individually_benign.items()
    )
    lines.append(f"individually: {benign}")
    if blame.minimal_reverts:
        revert_ids = " + ".join(c["id"] for c in blame.minimal_reverts)
        lines.append(f"minimal restore: revert {revert_ids}")
        for step in blame.restore["steps"]:
            lines.append(f"  {_step_line(step)}")
        verification = blame.restore["verification"]
        status = "clean" if verification["clean"] else f"dirty ({len(verification['violations'])} violations)"
        lines.append(f"  verification: {status}")
        alts = _alternative_lines(blame, revert_ids)
        if alts:
            lines.append(f"alternative minimal restores: {alts}")
    _emit(blame.to_dict(), args.json, "\n".join(lines))
    return 1


def _cmd_restore_plan(args: argparse.Namespace) -> int:
    env, events = _load(args)
    versions = replay(env, events)
    blame = analyze(versions)
    if blame.first_break is None or blame.restore is None:
        _emit({"restore": None}, args.json, "no invariant violation in replayed history; nothing to restore")
        return 0
    lines = ["minimal restore (smallest verified revert set):"]
    for step in blame.restore["steps"]:
        lines.append(f"  {_step_line(step)}")
    verification = blame.restore["verification"]
    status = "clean" if verification["clean"] else f"dirty ({len(verification['violations'])} violations)"
    lines.append(f"verification: {status}")
    chosen = " + ".join(s["change"] for s in blame.restore["steps"])
    alts = _alternative_lines(blame, chosen)
    if alts:
        lines.append(f"alternative minimal restores: {alts}")
    _emit({"restore": blame.restore}, args.json, "\n".join(lines))
    return 0 if verification["clean"] else 1


def _step_line(step: dict[str, Any]) -> str:
    target = f"{step['target_kind']}:{step['target']}"
    return f"{target} ({step['action']}): {_compact(step['from'])} -> {_compact(step['to'])}"


def _alternative_lines(blame, chosen_ids: str) -> str:
    chosen = set(chosen_ids.split(" + ")) if chosen_ids else set()
    alts = []
    for group in blame.alternative_reverts:
        ids = {c["id"] for c in group}
        if ids == chosen:
            continue
        alts.append("revert " + " + ".join(sorted(ids)))
    return " | ".join(alts)


def _cmd_entra_import(args: argparse.Namespace) -> int:
    baseline = SecurityEnvironment.load(args.baseline) if args.baseline else None
    result = adapt_export(args.input, baseline)

    lines = [_event_dict_line(event) for event in result.events]
    if args.out:
        Path(args.out).write_text("\n".join(lines) + "\n", encoding="utf-8")
        summary_stream = sys.stdout
        wrote = f"wrote: {args.out} ({len(result.events)} events)"
    else:
        summary_stream = sys.stderr
        wrote = None
        for line in lines:
            print(line)

    stats = result.stats
    summary_stream.write(_import_summary(args.input, stats, wrote, as_json=args.json))
    summary_stream.write("\n")
    return 0


def _event_dict(event: ChangeEvent) -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": event.id,
        "ts": event.ts,
        "actor": event.actor,
        "source": event.source,
        "target": event.target,
        "operation": event.operation,
    }
    if event.state_after is not None:
        out["state_after"] = event.state_after
    if event.state_before is not None:
        out["state_before"] = event.state_before
    if event.note:
        out["note"] = event.note
    return out


def _event_dict_line(event: ChangeEvent) -> str:
    return json.dumps(_event_dict(event))


def _import_summary(path: str, stats: dict[str, int], wrote: str | None, as_json: bool) -> str:
    payload: dict[str, Any] = {"input": path, **stats}
    if wrote:
        payload["wrote"] = wrote
    if as_json:
        return json.dumps(payload, indent=2)
    mapped_group = stats.get("mapped_group_membership", 0)
    mapped_ca = stats.get("mapped_ca_control", 0)
    passthrough = stats.get("passthrough", 0)
    skipped = stats.get("skipped_failed", 0)
    downgraded = stats.get("downgraded_update_to_create", 0) + stats.get(
        "downgraded_create_to_update", 0
    )
    lines = [
        (
            f"entries: {stats.get('total_entries', 0)} | "
            f"mapped: group membership {mapped_group}, CA control {mapped_ca} | "
            f"passthrough: {passthrough} | skipped failed: {skipped} | downgraded: {downgraded}"
        )
    ]
    reasons = {key: count for key, count in stats.items() if key.startswith("passthrough_") and count}
    for key, count in sorted(reasons.items()):
        lines.append(f"  {key}: {count}")
    if wrote:
        lines.append(wrote)
    return "\n".join(lines)


def _compact(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (DriftError, EventError, ReplayError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2