#!/usr/bin/env python3
"""Regenerate schema/conformance/v0/evaluator-cases.json from the scme engine.

Both test suites execute these cases, so this file is the cross-track
contract. Run from the repo root:

    PYTHONPATH=scme/src python3 scripts/generate_conformance.py

Edit the scme engine or the example fixtures, not the JSON output.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scme" / "src"))

from scme.evaluator import evaluate
from scme.model import SecurityEnvironment
from scme.mutations import Mutation, apply_mutations, load_mutations

OUT = ROOT / "schema" / "conformance" / "v0" / "evaluator-cases.json"


def case(name: str, env: SecurityEnvironment, mutations: list[Mutation], expected: list | None = None) -> dict:
    mutated = apply_mutations(env, mutations)
    violations = [
        {"resource": v.resource, "principal": v.principal, "path": v.path}
        for v in evaluate(mutated)
    ]
    out: dict = {"name": name, "env": mutated.to_dict(), "expected_violations": len(violations)}
    if violations:
        out["violations"] = violations
    if expected:
        out["expected"] = expected
    return out


def main() -> None:
    # Core story: MFA exception + group grant break the RMM path together.
    env = SecurityEnvironment.load(ROOT / "scme" / "examples" / "baseline.env.json")
    muts = {m.id: m for m in load_mutations(ROOT / "scme" / "examples" / "mutations.json")}
    edr_exclusion = Mutation(
        target="edr-policy", op="add_exclusion", args={"workload": "backup-agent"}, id="gen-edr"
    )
    core_cases = [
        case("baseline-clean", env, []),
        case("mfa-exception-alone", env, [muts["m1"]]),
        case("rmm-expansion-alone", env, [muts["m2"]]),
        case("benign-service-exception", env, [muts["m3"]]),
        case("benign-edr-exclusion", env, [muts["m4"]]),
        case(
            "edr-exclusion-matches-workload",
            env,
            [edr_exclusion],
            expected=[{"resource": "backup-vault", "principal": "alice", "path": ["e-alice-backup"]}],
        ),
        case(
            "combination-violates",
            env,
            [muts["m1"], muts["m2"]],
            expected=[{"resource": "mgmt-rmm", "principal": "alice", "path": ["e-alice-rmm"]}],
        ),
        case("all-mutations", env, [muts[f"m{i}"] for i in range(1, 5)]),
    ]

    # Membership story: group grant + membership change break together; an
    # unguarded edge breaks alone.
    menv = SecurityEnvironment.load(ROOT / "scme" / "examples" / "membership.env.json")
    gmuts = {m.id: m for m in load_mutations(ROOT / "scme" / "examples" / "membership.mutations.json")}
    membership_cases = [
        case("membership-baseline-clean", menv, []),
        case("membership-group-grant-alone", menv, [gmuts["g1"]]),
        case("membership-membership-add-alone", menv, [gmuts["g2"]]),
        case("membership-benign-noise", menv, [gmuts["g4"]]),
        case(
            "membership-unguarded-edge",
            menv,
            [gmuts["g3"]],
            expected=[{"resource": "mgmt-rmm", "principal": "svc-legacy", "path": ["e-legacy-migration"]}],
        ),
        case(
            "membership-combination",
            menv,
            [gmuts["g1"], gmuts["g2"]],
            expected=[{"resource": "mgmt-rmm", "principal": "temp-intern", "path": ["e-intern-rmm"]}],
        ),
        case("membership-all", menv, [gmuts[k] for k in ("g1", "g2", "g3", "g4")]),
    ]

    # Conditional access story (adr/0007): scope lives in control state.
    # Disabling a policy and excluding its scope are alternative minimal
    # causes of the same open paths.
    cenv = SecurityEnvironment.load(ROOT / "scme" / "examples" / "ca.env.json")
    cmuts = {m.id: m for m in load_mutations(ROOT / "scme" / "examples" / "ca.mutations.json")}
    ca_cases = [
        case("ca-baseline-clean", cenv, []),
        case(
            "ca-disable-mfa",
            cenv,
            [cmuts["c1"]],
            expected=[
                {"resource": "app-portal", "principal": "alice", "path": ["e-alice-app"]},
                {"resource": "app-portal", "principal": "bob", "path": ["e-bob-app"]},
            ],
        ),
        case(
            "ca-exclude-group",
            cenv,
            [cmuts["c2"]],
            expected=[
                {"resource": "app-portal", "principal": "alice", "path": ["e-alice-app"]},
                {"resource": "app-portal", "principal": "bob", "path": ["e-bob-app"]},
            ],
        ),
        case(
            "ca-exclude-user-global",
            cenv,
            [cmuts["c3"]],
            expected=[{"resource": "app-portal", "principal": "dave", "path": ["e-dave-app"]}],
        ),
        case(
            "ca-exclude-user-specific",
            cenv,
            [cmuts["c4"]],
            expected=[{"resource": "app-portal", "principal": "erin", "path": ["e-erin-app"]}],
        ),
        case("ca-combination", cenv, [cmuts["c1"], cmuts["c3"]]),
        case("ca-all", cenv, [cmuts[k] for k in ("c1", "c2", "c3", "c4")]),
    ]

    # Control-kind story (roadmap scme #1): firewall, backup immutability, and
    # app-scope controls each guard a path to a required resource. Weakening any
    # one opens a non-admin path; the three are independent, so combinations
    # stack their violations.
    tnv = SecurityEnvironment.load(ROOT / "scme" / "examples" / "controls.env.json")
    tmuts = {m.id: m for m in load_mutations(ROOT / "scme" / "examples" / "controls.mutations.json")}
    control_cases = [
        case("controls-baseline-clean", tnv, []),
        case(
            "controls-fw-disable",
            tnv,
            [tmuts["k1"]],
            expected=[
                {"resource": "file-share", "principal": "alice", "path": ["e-alice-share"]}
            ],
        ),
        case(
            "controls-fw-allow-protocol",
            tnv,
            [tmuts["k2"]],
            expected=[
                {"resource": "file-share", "principal": "alice", "path": ["e-alice-share"]}
            ],
        ),
        case(
            "controls-imm-disable",
            tnv,
            [tmuts["k3"]],
            expected=[
                {"resource": "backup-vault", "principal": "svc-legacy", "path": ["e-svc-backup"]}
            ],
        ),
        case(
            "controls-scope-exempt",
            tnv,
            [tmuts["k4"]],
            expected=[
                {"resource": "file-share", "principal": "app-1", "path": ["e-app-share"]}
            ],
        ),
        case("controls-combination", tnv, [tmuts["k1"], tmuts["k3"]]),
        case("controls-all", tnv, [tmuts[k] for k in ("k1", "k2", "k3", "k4")]),
    ]

    doc = {
        "apiVersion": "posture/v0",
        "description": (
            "Cross-track evaluator contract. Both scme and sdg test suites execute every case: "
            "the environment must evaluate to exactly expected_violations violations. "
            "Regenerate with scripts/generate_conformance.py; do not edit by hand."
        ),
        "cases": core_cases + membership_cases + ca_cases + control_cases,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    for c in doc["cases"]:
        print(f"{c['name']}: {c['expected_violations']}")


if __name__ == "__main__":
    main()