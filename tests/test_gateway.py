"""Gateway enforcement — effect-typed block at the leaf (LLD §6)."""

import pytest

from guardrail.crypto import verify_jwt
from guardrail.gateway import DenyError, Gateway
from guardrail.registry import Registry

READ_WRITE = {"reads": ["patient_records"], "writes": ["audit_log"], "egress": False}
READ_ONLY = {"reads": ["patient_records"], "writes": [], "egress": False}


def _read_only_child():
    reg = Registry()
    gw = Gateway(reg)
    parent = verify_jwt(reg.mint_root("agent-1", READ_WRITE), reg.public_key)
    child_token = reg.spawn(parent, "agent-5", READ_ONLY)
    return reg, gw, child_token


def test_read_only_call_allowed():
    _reg, gw, child = _read_only_child()
    result = gw.handle_call(child, "patient_lookup", "lookup")
    assert result["status"] == "executed"


def test_semantic_gap_catch_at_leaf():
    """A read-named op that DECLARES a write is denied pre-action for a read-only child."""
    _reg, gw, child = _read_only_child()
    with pytest.raises(DenyError) as exc:
        gw.handle_call(child, "patient_lookup", "lookup_and_log")
    assert exc.value.pre_action is True  # nothing fired


def test_revoked_credential_denied():
    reg, gw, child = _read_only_child()
    claims = verify_jwt(child, reg.public_key)
    reg.revoke(claims["jti"])
    with pytest.raises(DenyError):
        gw.handle_call(child, "patient_lookup", "lookup")


def test_tree_budget_enforced_at_root():
    reg = Registry()
    gw = Gateway(reg)
    parent_token = reg.mint_root("agent-1", READ_WRITE, budget=2)
    parent = verify_jwt(parent_token, reg.public_key)
    child = reg.spawn(parent, "agent-5", READ_ONLY)

    # Parent + child share the root's aggregate budget of 2.
    gw.handle_call(parent_token, "patient_lookup", "lookup")
    gw.handle_call(child, "patient_lookup", "lookup")
    with pytest.raises(DenyError) as exc:
        gw.handle_call(child, "patient_lookup", "lookup")
    assert "budget" in exc.value.reason
