"""Subset-at-spawn — the single property that defends the whole tree (LLD §5, §8)."""

import pytest

from guardrail.crypto import verify_jwt
from guardrail.effects import subset
from guardrail.registry import AttenuationError, Registry

READ_WRITE = {"reads": ["patient_records"], "writes": ["audit_log"], "egress": False}
READ_ONLY = {"reads": ["patient_records"], "writes": [], "egress": False}


def test_subset_truth_table():
    assert subset(READ_ONLY, READ_WRITE)
    assert not subset(READ_WRITE, READ_ONLY)  # write ∉ read-only parent
    assert subset(READ_ONLY, READ_ONLY)
    # egress can only narrow: child egress requires parent egress
    assert not subset({"reads": [], "writes": [], "egress": True}, READ_ONLY)
    assert subset(
        {"reads": [], "writes": [], "egress": False}, {"reads": [], "writes": [], "egress": True}
    )


def test_legitimate_narrowing_mints_child_with_provenance():
    reg = Registry()
    parent = verify_jwt(
        reg.mint_root("agent-1", READ_WRITE, on_behalf_of="pradeep"), reg.public_key
    )
    child_token = reg.spawn(parent, "agent-5", READ_ONLY)
    child = verify_jwt(child_token, reg.public_key)

    assert child["effects"] == READ_ONLY
    # act chain shows "agent-5 on behalf of agent-1 on behalf of pradeep"
    assert child["act"]["sub"] == "agent-1"
    assert child["act"]["act"]["sub"] == "pradeep"


def test_escalation_refused_under_compromise():
    """A read-only (hijacked) child cannot spawn a grandchild that can write."""
    reg = Registry()
    parent = verify_jwt(reg.mint_root("agent-1", READ_WRITE), reg.public_key)
    child = verify_jwt(reg.spawn(parent, "agent-5", READ_ONLY), reg.public_key)

    with pytest.raises(AttenuationError):
        reg.spawn(
            child,
            "agent-9",
            {"reads": ["patient_records"], "writes": ["audit_log"], "egress": False},
        )


def test_chain_root_keys_to_root_agent():
    reg = Registry()
    parent = verify_jwt(reg.mint_root("agent-1", READ_WRITE), reg.public_key)
    reg.spawn(parent, "agent-5", READ_ONLY)
    assert reg.chain_root("agent-5") == "agent-1"
    assert reg.chain_root("agent-1") == "agent-1"
