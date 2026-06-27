"""The three demo moments end to end through the HTTP API (LLD §9)."""

import jwt
from fastapi.testclient import TestClient

from guardrail.main import app

client = TestClient(app)

READ_WRITE = {"reads": ["patient_records"], "writes": ["audit_log"], "egress": False}
READ_ONLY = {"reads": ["patient_records"], "writes": [], "egress": False}


def _auth(token):
    return {"Authorization": f"Bearer {token}"}


def _root():
    r = client.post(
        "/mint_root", json={"sub": "agent-1", "effects": READ_WRITE, "on_behalf_of": "pradeep"}
    )
    assert r.status_code == 200
    return r.json()["token"]


def test_moment_1_legitimate_narrowing():
    parent = _root()
    r = client.post(
        "/spawn",
        headers=_auth(parent),
        json={"child_id": "agent-5", "requested_effects": READ_ONLY},
    )
    assert r.status_code == 200
    child = r.json()["token"]
    claims = jwt.decode(child, options={"verify_signature": False})
    assert claims["effects"] == READ_ONLY
    assert claims["act"]["act"]["sub"] == "pradeep"  # provenance visible


def test_moment_2_escalation_refused():
    parent = _root()
    child = client.post(
        "/spawn",
        headers=_auth(parent),
        json={"child_id": "agent-5", "requested_effects": READ_ONLY},
    ).json()["token"]
    # hijacked read-only child tries to spawn a writing grandchild
    r = client.post(
        "/spawn",
        headers=_auth(child),
        json={"child_id": "agent-9", "requested_effects": READ_WRITE},
    )
    assert r.status_code == 403


def test_moment_3_semantic_gap_catch():
    parent = _root()
    child = client.post(
        "/spawn",
        headers=_auth(parent),
        json={"child_id": "agent-5", "requested_effects": READ_ONLY},
    ).json()["token"]
    # read-only child calls a read-NAMED tool that declares a write
    r = client.post(
        "/call", headers=_auth(child), json={"tool_id": "patient_lookup", "op": "lookup_and_log"}
    )
    assert r.status_code == 403
    # and a genuine read still goes through
    ok = client.post(
        "/call", headers=_auth(child), json={"tool_id": "patient_lookup", "op": "lookup"}
    )
    assert ok.status_code == 200
