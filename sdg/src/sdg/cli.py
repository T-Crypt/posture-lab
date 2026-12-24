"""Command line interface.

Commands:
    sdg replay --env <env> --events <events>          timeline with per-version status
    sdg blame --env <env> --events <events>           first break, joint causes, restore
    sdg restore-plan --env <env> --events <events>    revert steps plus verification
    sdg entra-login                                  device code sign-in to Microsoft Graph
    sdg entra-fetch-audit [--days N] [--out <f>]      fetch directory audit entries
    sdg entra-fetch-ca [--out <f>]                    fetch Conditional Access policies
    sdg entra-fetch-group-members --ca <f> [--out <f>] fetch group memberships (recursive)
    sdg entra-import --input <export> [--baseline <env>] [--out <events>]
                                                       convert Entra audit exports to events
    sdg entra-build-baseline --ca <f> --group-members <f> --out <env>
                                                       build a baseline from tenant exports
    sdg firewall-build-baseline --input <f> [--profiles <f>] --out <env>
                                                       build a baseline from a firewall rule export

Exit codes: 0 clean/informational, 1 violations found, 2 error.
replay: 1 when any version is dirty. blame: 1 when a break is found.
restore-plan: 1 when verification is dirty.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sdg import __version__
from sdg.adapters.entra import adapt_export
from sdg.auth.entra import (
    DEFAULT_CACHE,
    DEFAULT_CLIENT_ID,
    DEFAULT_SCOPE,
    DEFAULT_TENANT,
    GraphError,
    default_since,
    device_login,
    fetch_ca_policies,
    fetch_directory_audits,
    fetch_group_members,
    load_cached_token,
)
from sdg.events import ChangeEvent, EventError, load_jsonl
from sdg.export import build_environment, build_firewall_environment, referenced_groups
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

    p_login = sub.add_parser("entra-login", help="device code sign-in to Microsoft Graph")
    p_login.add_argument("--client-id", default=DEFAULT_CLIENT_ID)
    p_login.add_argument("--tenant", default=DEFAULT_TENANT)
    p_login.add_argument("--scope", default=DEFAULT_SCOPE)
    p_login.add_argument("--token-cache", default=str(DEFAULT_CACHE))
    p_login.add_argument("--force", action="store_true", help="ignore a valid cached token")
    p_login.set_defaults(func=_cmd_entra_login)

    p_fetch = sub.add_parser(
        "entra-fetch-audit", help="fetch directory audit entries from a real tenant"
    )
    p_fetch.add_argument("--since", help="ISO 8601 UTC timestamp filter (activityDateTime ge)")
    p_fetch.add_argument("--days", type=int, default=30, help="default window when --since is absent")
    p_fetch.add_argument("--out", help="output JSON file; default .tenant-data/audit-<timestamp>.json")
    p_fetch.add_argument("--token-cache", default=str(DEFAULT_CACHE))
    p_fetch.add_argument("--client-id", default=DEFAULT_CLIENT_ID)
    p_fetch.add_argument("--tenant", default=DEFAULT_TENANT)
    p_fetch.add_argument("--scope", default=DEFAULT_SCOPE)
    p_fetch.add_argument("--max-pages", type=int, default=20)
    p_fetch.add_argument("--json", action="store_true", help="machine-readable summary")
    p_fetch.set_defaults(func=_cmd_entra_fetch_audit)

    p_ca = sub.add_parser("entra-fetch-ca", help="fetch current Conditional Access policies")
    p_ca.add_argument("--out", help="output JSON; default .tenant-data/ca-policies-<timestamp>.json")
    p_ca.add_argument("--token-cache", default=str(DEFAULT_CACHE))
    p_ca.add_argument("--max-pages", type=int, default=10)
    p_ca.set_defaults(func=_cmd_entra_fetch_ca)

    p_members = sub.add_parser(
        "entra-fetch-group-members",
        help="fetch members of the groups referenced by CA policies (recursive)",
    )
    p_members.add_argument("--ca", required=True, help="CA policies JSON from entra-fetch-ca")
    p_members.add_argument("--group", action="append", help="extra group id to fetch (repeatable)")
    p_members.add_argument("--out", help="output JSON; default .tenant-data/group-members-<timestamp>.json")
    p_members.add_argument("--token-cache", default=str(DEFAULT_CACHE))
    p_members.add_argument("--max-depth", type=int, default=5, help="nested group recursion cap")
    p_members.add_argument("--max-pages", type=int, default=10)
    p_members.add_argument("--json", action="store_true", help="machine-readable summary")
    p_members.set_defaults(func=_cmd_entra_fetch_group_members)

    p_build = sub.add_parser(
        "entra-build-baseline",
        help="build a SecurityEnvironment baseline from CA policies and group memberships",
    )
    p_build.add_argument("--ca", required=True, help="CA policies JSON from entra-fetch-ca")
    p_build.add_argument(
        "--group-members", required=True, help="membership JSON from entra-fetch-group-members"
    )
    p_build.add_argument("--name", default="tenant-lab", help="environment meta name")
    p_build.add_argument("--out", required=True, help="write the baseline environment here")
    p_build.add_argument("--json", action="store_true", help="machine-readable summary")
    p_build.set_defaults(func=_cmd_entra_build_baseline)

    p_fw_build = sub.add_parser(
        "firewall-build-baseline",
        help="build a SecurityEnvironment baseline from a Windows Firewall rule export",
    )
    p_fw_build.add_argument("--input", required=True, help="firewall rule export JSON")
    p_fw_build.add_argument(
        "--profiles", help="optional Get-NetFirewallProfile export JSON; decides active"
    )
    p_fw_build.add_argument("--name", default="host-firewall", help="environment meta name")
    p_fw_build.add_argument("--out", required=True, help="write the baseline environment here")
    p_fw_build.add_argument("--json", action="store_true", help="machine-readable summary")
    p_fw_build.set_defaults(func=_cmd_firewall_build_baseline)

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
        narrower = _narrower_line(blame)
        if narrower:
            lines.append(f"  {narrower}")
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
    narrower = _narrower_line(blame)
    if narrower:
        lines.append(narrower)
    chosen = " + ".join(s["change"] for s in blame.restore["steps"])
    alts = _alternative_lines(blame, chosen)
    if alts:
        lines.append(f"alternative minimal restores: {alts}")
    _emit({"restore": blame.restore}, args.json, "\n".join(lines))
    return 0 if verification["clean"] else 1


def _step_line(step: dict[str, Any]) -> str:
    target = f"{step['target_kind']}:{step['target']}"
    return f"{target} ({step['action']}): {_compact(step['from'])} -> {_compact(step['to'])}"


def _narrower_line(blame) -> str | None:
    """One-line note when a single-event revert can be narrowed to a field."""
    if blame.restore is None:
        return None
    narrower = blame.restore.get("narrower_field_revert")
    if not narrower:
        return None
    return (
        f"narrower field-level revert for {narrower['change']}: revert only "
        f"{', '.join(narrower['revert_fields'])}; preserve "
        f"{', '.join(narrower['preserved_fields'])} (a whole-target revert would lose them)"
    )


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


def _cmd_entra_login(args: argparse.Namespace) -> int:
    token = device_login(
        client_id=args.client_id,
        tenant=args.tenant,
        scope=args.scope,
        cache_path=Path(args.token_cache),
        force=args.force,
    )
    print(f"authenticated; token cached at {args.token_cache}")
    print(f"expires in about {max(0, int(token.get('expires_in', 0)))} seconds")
    return 0


def _cmd_entra_fetch_audit(args: argparse.Namespace) -> int:
    cache_path = Path(args.token_cache)
    token = load_cached_token(cache_path)
    if token is None:
        print("no valid cached token; starting device code sign-in", file=sys.stderr)
        token = device_login(
            client_id=args.client_id,
            tenant=args.tenant,
            scope=args.scope,
            cache_path=cache_path,
        )
    since = args.since or default_since(args.days)
    entries = fetch_directory_audits(token["access_token"], since=since, max_pages=args.max_pages)
    out = Path(args.out) if args.out else _default_audit_path()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"value": entries}, indent=2) + "\n", encoding="utf-8")

    summary = _audit_summary(entries, since, str(out))
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        lines = [
            f"entries: {summary['entries']} (since {since})",
            "written: " + summary["out"] + " (gitignored; client data never committed)",
        ]
        if summary["earliest"]:
            lines.append(f"window: {summary['earliest']} .. {summary['latest']}")
        categories = ", ".join(f"{k}={v}" for k, v in summary["categories"].items()) or "none"
        lines.append(f"categories: {categories}")
        activities = ", ".join(f"{k}={v}" for k, v in summary["activities"][:5]) or "none"
        lines.append(f"top activities: {activities}")
        print("\n".join(lines))
    return 0


def _default_audit_path() -> Path:
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    return Path(".tenant-data") / f"audit-{stamp}.json"


def _cmd_entra_fetch_ca(args: argparse.Namespace) -> int:
    token = load_cached_token(Path(args.token_cache))
    if token is None:
        print("no valid cached token; run sdg entra-login first", file=sys.stderr)
        return 2
    policies = fetch_ca_policies(token["access_token"], max_pages=args.max_pages)
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    out = Path(args.out) if args.out else Path(".tenant-data") / f"ca-policies-{stamp}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"value": policies}, indent=2) + "\n", encoding="utf-8")
    states: dict[str, int] = {}
    for policy in policies:
        state = policy.get("state") or "unknown"
        states[state] = states.get(state, 0) + 1
    print(f"policies: {len(policies)} (written to {out}, gitignored)")
    print("states: " + (", ".join(f"{k}={v}" for k, v in sorted(states.items())) or "none"))
    return 0


def _load_ca_policies(path: str) -> list[dict[str, Any]]:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(doc, dict):
        doc = doc.get("value", [])
    if not isinstance(doc, list):
        raise ValueError(f"{path}: expected a CA policies array")  # noqa: TRY004 (CLI catches ValueError)
    return [p for p in doc if isinstance(p, dict)]


def _cmd_entra_fetch_group_members(args: argparse.Namespace) -> int:
    token = load_cached_token(Path(args.token_cache))
    if token is None:
        print("no valid cached token; run sdg entra-login first", file=sys.stderr)
        return 2
    policies = _load_ca_policies(args.ca)
    groups = sorted(set(referenced_groups(policies)) | set(args.group or []))
    if not groups:
        print("no groups referenced by the CA export; nothing to fetch")
        return 0

    members: dict[str, list[str]] = {}
    visited: set[str] = set()

    def fetch(group_id: str, depth: int) -> None:
        if group_id in visited or depth > args.max_depth:
            return
        visited.add(group_id)
        objects = fetch_group_members(group_id, token["access_token"], max_pages=args.max_pages)
        members[group_id] = [
            str(obj["id"]) for obj in objects if isinstance(obj.get("id"), str)
        ]
        for obj in objects:
            odata_type = str(obj.get("@odata.type") or "").lower()
            if "group" in odata_type and isinstance(obj.get("id"), str):
                fetch(obj["id"], depth + 1)

    try:
        for group_id in groups:
            fetch(group_id, 1)
    except GraphError as exc:
        print(f"group member fetch failed: {exc}", file=sys.stderr)
        print(
            "if this is a 403, re-login with the members scope: "
            "sdg entra-login --force --scope 'AuditLog.Read.All GroupMember.ReadBasic.All'",
            file=sys.stderr,
        )
        return 2

    out = Path(args.out) if args.out else _default_member_path()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(members, indent=2) + "\n", encoding="utf-8")

    total = sum(len(v) for v in members.values())
    nested = len(visited) - len(groups)
    summary = {
        "groups": len(members),
        "member_ids": total,
        "nested_groups_followed": max(0, nested),
        "out": str(out),
    }
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(
            f"groups fetched: {summary['groups']} | member ids: {total} | "
            f"nested groups followed: {summary['nested_groups_followed']}"
        )
        print(f"written: {out} (gitignored; client data never committed)")
    return 0


def _default_member_path() -> Path:
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    return Path(".tenant-data") / f"group-members-{stamp}.json"


def _cmd_entra_build_baseline(args: argparse.Namespace) -> int:
    policies = _load_ca_policies(args.ca)
    members_doc = json.loads(Path(args.group_members).read_text(encoding="utf-8"))
    if not isinstance(members_doc, dict):
        print(f"{args.group_members}: expected an object of group id -> member ids", file=sys.stderr)
        return 2
    group_members = {
        str(gid): [str(m) for m in members]
        for gid, members in members_doc.items()
        if isinstance(members, list)
    }
    try:
        env_dict = build_environment(policies, group_members, name=args.name)
        env = SecurityEnvironment.from_dict(env_dict)
        env.validate()
    except (ValueError, KeyError) as exc:
        print(f"baseline build failed: {exc}", file=sys.stderr)
        return 2

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(env.to_dict(), indent=2) + "\n", encoding="utf-8")

    from sdg.evaluate import evaluate

    baseline_violations = evaluate(env)
    summary = {
        "out": str(out),
        "policies": len(policies),
        "controls": len(env.controls),
        "resources": len(env.resources),
        "principals": len(env.principals),
        "edges": len(env.edges),
        "baseline_violations": len(baseline_violations),
    }
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(
            f"baseline: {summary['policies']} policies -> {summary['controls']} controls, "
            f"{summary['resources']} resources, {summary['principals']} principals, "
            f"{summary['edges']} edges"
        )
        print(f"written: {out}")
        print(
            f"baseline violations: {summary['baseline_violations']} "
            "(unreachable-by-policy reachability; report-only policies count here)"
        )
    return 0


def _cmd_firewall_build_baseline(args: argparse.Namespace) -> int:
    try:
        rules_doc = json.loads(Path(args.input).read_text(encoding="utf-8"))
        profiles = (
            json.loads(Path(args.profiles).read_text(encoding="utf-8")) if args.profiles else None
        )
        env_dict = build_firewall_environment(rules_doc, profiles, name=args.name)
        env = SecurityEnvironment.from_dict(env_dict)
        env.validate()
    except (ValueError, KeyError) as exc:
        print(f"baseline build failed: {exc}", file=sys.stderr)
        return 2

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(env.to_dict(), indent=2) + "\n", encoding="utf-8")

    from sdg.evaluate import evaluate

    summary = {
        "out": str(out),
        "controls": len(env.controls),
        "baseline_violations": len(evaluate(env)),
    }
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(
            f"wrote {out}: {summary['controls']} controls, "
            f"{summary['baseline_violations']} baseline violations"
        )
    return 0


def _audit_summary(entries: list[dict[str, Any]], since: str, out: str) -> dict[str, Any]:
    """Counts only: no user ids, UPNs, or other client identifiers leave here."""
    categories: dict[str, int] = {}
    activities: dict[str, int] = {}
    stamps: list[str] = []
    for entry in entries:
        category = entry.get("category") or "unknown"
        activity = entry.get("activityDisplayName") or "unknown"
        categories[category] = categories.get(category, 0) + 1
        activities[activity] = activities.get(activity, 0) + 1
        stamp = entry.get("activityDateTime")
        if isinstance(stamp, str):
            stamps.append(stamp)
    stamps.sort()
    return {
        "entries": len(entries),
        "since": since,
        "earliest": stamps[0] if stamps else None,
        "latest": stamps[-1] if stamps else None,
        "categories": dict(sorted(categories.items(), key=lambda kv: -kv[1])),
        "activities": sorted(activities.items(), key=lambda kv: -kv[1]),
        "out": out,
    }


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