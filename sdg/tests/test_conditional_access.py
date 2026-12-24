"""conditional_access kind mirrors scme semantics (adr/0007), pinned directly."""


def _principal(pid: str, groups=None):
    from sdg.model import Principal as P

    return P(id=pid, type="user", groups=list(groups or []))


def _edge():
    from sdg.model import Edge

    return Edge(id="e1", from_="p", to="r", via="conditional_access", requires=[])


def _control(state):
    from sdg.model import Control

    return Control(id="c", control_class="identity", kind="conditional_access", state=state)


def test_conditional_access_semantics():
    from sdg.evaluate import is_effective

    cases = [
        # (state, principal, groups, expected)
        ({"active": False}, "a", [], False),
        ({"active": True}, "a", [], True),  # empty include = everyone
        ({"active": True}, "b", ["staff"], True),
        ({"active": True, "include_groups": ["staff"]}, "a", ["staff"], True),
        ({"active": True, "include_groups": ["staff"]}, "a", ["other"], False),
        ({"active": True, "include_users": ["erin"]}, "erin", [], True),
        ({"active": True, "include_users": ["erin"]}, "x", [], False),
        ({"active": True, "include_groups": ["staff"], "exclude_users": ["alice"]},
         "alice", ["staff"], False),
        ({"active": True, "include_users": ["alice"], "exclude_groups": ["staff"]},
         "alice", ["staff"], False),
        ({"active": True, "include_users": ["alice"], "exclude_groups": ["staff"]},
         "alice", [], True),
    ]
    for state, pid, groups, expected in cases:
        control = _control(state)
        assert is_effective(control, _principal(pid, groups), _edge()) is expected, (state, pid, groups)


def test_unknown_kind_still_raises():
    import pytest

    from sdg.evaluate import is_effective
    from sdg.model import DriftError

    control = _control({"active": True})
    control.kind = "nope"
    with pytest.raises(DriftError, match="unknown control kind"):
        is_effective(control, _principal("a"), _edge())