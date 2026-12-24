"""Build a SecurityEnvironment baseline from a Windows Firewall rule export.

The input is the rule list a Windows host produces from `Get-NetFirewallRule`
and its associated filter cmdlets. The rule object carries Name, DisplayName,
Enabled, Action, Direction and Profile; protocol, port and program conditions
live in one-to-one associated filter objects, retrieved per rule with
`Get-NetFirewallPortFilter` and `Get-NetFirewallApplicationFilter` (NetSecurity
module docs on Microsoft Learn, verified 2026-12-23:
https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallrule).
An export wrapper joins them into one object per rule:

    Get-NetFirewallRule -All | ForEach-Object {
        $rule = $_
        $port = $rule | Get-NetFirewallPortFilter
        $app = $rule | Get-NetFirewallApplicationFilter
        [pscustomobject]@{
            Name = $rule.Name; Enabled = $rule.Enabled; Action = $rule.Action
            Direction = $rule.Direction; Profile = $rule.Profile
            Protocol = $port.Protocol; LocalPort = $port.LocalPort
            Program = $app.Program
        }
    } | ConvertTo-Json -Depth 4

Mapping into the IR:

- One `firewall` control for the whole export. `active` comes from an optional
  profile document (`Get-NetFirewallProfile | ConvertTo-Json`): with profiles,
  the firewall is active when any profile is enabled; without them, the export
  itself implies an active firewall.
- `allow_protocols`: lowercased protocol names of enabled Allow rules. Numeric
  and "Any" protocols do not name a mechanism and are skipped.
- `allow_workloads`: program basenames of enabled Allow rules that name a
  program; empty and "Any" programs are skipped.
- Block rules and disabled rules change nothing: the firewall kind only opens
  traffic that matches an allow rule.
- Principals, resources and edges stay empty. A firewall export names
  mechanisms, not topology; merge the control into a baseline that carries
  edges to analyze path exposure, where scme mutations weaken the firewall
  against real reachability.

Pure functions throughout; validation and writing are the CLI's job.
"""

from __future__ import annotations

from typing import Any

CONTROL_ID = "firewall"
CONTROL_CLASS = "network"
CONTROL_KIND = "firewall"
ACTIONS = ("allow", "block")


class BuilderError(ValueError):
    """Raised when an export document cannot be built into an environment."""


def _rules_document(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, dict):
        data = data.get("rules")
    if not isinstance(data, list):
        raise BuilderError("expected a list of rules, or an object with a 'rules' list")
    rules = []
    for index, rule in enumerate(data, start=1):
        if not isinstance(rule, dict):
            raise BuilderError(f"rule {index}: expected an object")
        name = rule.get("Name")
        if not isinstance(name, str) or not name:
            raise BuilderError(f"rule {index}: 'Name' is required")
        action = rule.get("Action")
        if not isinstance(action, str) or action.lower() not in ACTIONS:
            raise BuilderError(
                f"rule {name!r}: 'Action' must be Allow or Block, got {action!r}"
            )
        if not isinstance(rule.get("Enabled"), bool):
            raise BuilderError(f"rule {name!r}: 'Enabled' must be a boolean")
        rules.append(rule)
    return rules


def _program_name(program: Any) -> str | None:
    """The basename of a rule's program path, or None when it names nothing."""
    if not isinstance(program, str) or not program:
        return None
    name = program.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    return name.lower() if name and name.lower() != "any" else None


def _protocol_label(protocol: Any) -> str | None:
    """The lowercased protocol name of a rule, or None when it names nothing."""
    if not isinstance(protocol, str):
        return None
    label = protocol.strip().lower()
    if not label or label == "any" or label.isdigit():
        return None
    return label


def _profiles_active(profiles: Any) -> bool:
    if profiles is None:
        return True
    if not isinstance(profiles, list) or not profiles:
        raise BuilderError("profiles: expected a list of profile objects")
    active = False
    for index, profile in enumerate(profiles, start=1):
        if not isinstance(profile, dict):
            raise BuilderError(f"profile {index}: expected an object")
        if profile.get("Enabled") is True:
            active = True
    return active


def build_environment(
    rules_doc: Any,
    profiles: Any = None,
    *,
    name: str = "host-firewall",
    provider: str = "firewall",
) -> dict[str, Any]:
    """Build a SecurityEnvironment IR dict from a firewall rule export.

    `rules_doc` is the rule list (or an object with a `rules` list) as the
    export wrapper emits it. `profiles`, when given, is the
    `Get-NetFirewallProfile` list that decides whether the firewall is active.
    """
    rules = _rules_document(rules_doc)
    allow_protocols: set[str] = set()
    allow_workloads: set[str] = set()
    for rule in rules:
        if rule["Action"].lower() != "allow" or not rule["Enabled"]:
            continue
        protocol = _protocol_label(rule.get("Protocol"))
        if protocol:
            allow_protocols.add(protocol)
        workload = _program_name(rule.get("Program"))
        if workload:
            allow_workloads.add(workload)
    state = {
        "active": _profiles_active(profiles),
        "allow_protocols": sorted(allow_protocols),
        "allow_workloads": sorted(allow_workloads),
    }
    return {
        "apiVersion": "posture/v0",
        "kind": "SecurityEnvironment",
        "meta": {"name": name, "provider": provider},
        "principals": [],
        "resources": [],
        "controls": [
            {"id": CONTROL_ID, "class": CONTROL_CLASS, "kind": CONTROL_KIND, "state": state}
        ],
        "edges": [],
    }