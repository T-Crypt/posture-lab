"""Control kinds added for roadmap scme #1: firewall, backup immutability, app scopes.

Each kind answers is_effective differently, and the new mutation ops are pure
state transforms. The last test pins the cross-track contract: scme and sdg
must register the same set of kinds, because the shared conformance cases run
through both evaluators.
"""

from sdg.evaluate import KIND_EFFECTIVE

from scme.controls import is_effective
from scme.model import Control, Edge, Principal
from scme.modules import EFFECTIVE_FOR, MUTATION_OPS


def _control(kind: str, state: dict) -> Control:
    return Control(id="c", control_class="network", kind=kind, state=state)


def _edge(via: str = "https", workload: str | None = None) -> Edge:
    return Edge(id="e", from_="p", to="r", via=via, workload=workload)


def _principal(pid: str = "p", groups: list[str] | None = None) -> Principal:
    return Principal(id=pid, type="user", groups=groups or [])


# --- firewall ---


def test_firewall_guards_when_active_and_no_allow_rule():
    control = _control("firewall", {"active": True, "allow_protocols": [], "allow_workloads": []})
    assert is_effective(control, _principal(), _edge(via="https"))


def test_firewall_not_effective_when_inactive():
    control = _control("firewall", {"active": False})
    assert not is_effective(control, _principal(), _edge(via="https"))


def test_firewall_allow_protocol_opens_that_traffic():
    control = _control("firewall", {"active": True, "allow_protocols": ["smb"], "allow_workloads": []})
    assert not is_effective(control, _principal(), _edge(via="smb"))
    assert is_effective(control, _principal(), _edge(via="https"))


def test_firewall_allow_workload_opens_that_traffic():
    control = _control("firewall", {"active": True, "allow_protocols": [], "allow_workloads": ["backup-agent"]})
    assert not is_effective(control, _principal(), _edge(via="https", workload="backup-agent"))
    assert is_effective(control, _principal(), _edge(via="https", workload="other"))
    # A null workload is never matched by an allow-workload rule.
    assert is_effective(control, _principal(), _edge(via="https", workload=None))


# --- backup immutability ---


def test_backup_immutability_guards_only_while_immutable():
    assert is_effective(_control("backup_immutability", {"immutable": True}), _principal(), _edge())
    assert not is_effective(_control("backup_immutability", {"immutable": False}), _principal(), _edge())


# --- application scopes ---


def test_application_scopes_guards_unless_exempted():
    enforced = _control("application_scopes", {"enforced": True, "exempted_apps": []})
    assert is_effective(enforced, _principal("app-1"), _edge())
    exempt = _control("application_scopes", {"enforced": True, "exempted_apps": ["app-1"]})
    assert not is_effective(exempt, _principal("app-1"), _edge())
    assert is_effective(exempt, _principal("app-2"), _edge())
    disabled = _control("application_scopes", {"enforced": False})
    assert not is_effective(disabled, _principal("app-1"), _edge())


# --- new mutation ops are pure state transforms ---


def test_firewall_allow_ops_transform_state_without_mutation():
    state = {"active": True, "allow_protocols": [], "allow_workloads": []}
    control = _control("firewall", state)
    after_protocol = MUTATION_OPS["add_allow_protocol"](state, {"protocol": "smb"}, control)
    assert after_protocol["allow_protocols"] == ["smb"]
    after_workload = MUTATION_OPS["add_allow_workload"](after_protocol, {"workload": "agent"}, control)
    assert after_workload["allow_workloads"] == ["agent"]
    # The original state is untouched (ops are pure).
    assert state == {"active": True, "allow_protocols": [], "allow_workloads": []}


def test_add_scope_exemption_transforms_state():
    state = {"enforced": True, "exempted_apps": []}
    control = _control("application_scopes", state)
    after = MUTATION_OPS["add_scope_exemption"](state, {"app": "app-1"}, control)
    assert after["exempted_apps"] == ["app-1"]
    assert state["exempted_apps"] == []


# --- cross-track registry sync ---


def test_scme_and_sdg_register_the_same_control_kinds():
    # The conformance cases run through both evaluators; a kind registered on
    # one track but not the other would drift on the shared contract.
    assert set(EFFECTIVE_FOR) == set(KIND_EFFECTIVE)