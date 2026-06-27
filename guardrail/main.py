"""FastAPI wiring: registry + /spawn + gateway in one process for the demo.

Endpoints:
  POST /mint_root   admin/demo convenience — mint a root agent credential
  POST /spawn       registry: mint a child credential iff child.effects ⊆ parent
  POST /call        gateway: forward a tool call iff its declared effect fits the lane

The registry holds the private key; the gateway is constructed with only the public
key. Agents are HTTP clients (curl / httpx).
"""

from __future__ import annotations

from typing import Any

import jwt
from fastapi import Body, FastAPI, Header, HTTPException

from .crypto import verify_jwt
from .gateway import DenyError, Gateway
from .registry import AttenuationError, Registry, RevokedError

registry = Registry()
gateway = Gateway(registry)

app = FastAPI(title="Agent Guardrail", version="0.1.0")


def _bearer(authorization: str | None) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "missing bearer credential")
    return authorization.split(" ", 1)[1]


@app.post("/mint_root")
def mint_root(body: dict[str, Any] = Body(...)) -> dict[str, str]:
    token = registry.mint_root(
        sub=body["sub"],
        effects=body["effects"],
        on_behalf_of=body.get("on_behalf_of"),
        budget=int(body.get("budget", 100)),
    )
    return {"token": token}


@app.post("/spawn")
def spawn(
    body: dict[str, Any] = Body(...),
    authorization: str | None = Header(default=None),
) -> dict[str, str]:
    parent_cred = _bearer(authorization)
    try:
        parent_claims = verify_jwt(parent_cred, registry.public_key)
    except jwt.InvalidTokenError as exc:
        raise HTTPException(401, f"invalid parent credential: {exc}") from exc

    try:
        token = registry.spawn(parent_claims, body["child_id"], body["requested_effects"])
    except AttenuationError as exc:
        raise HTTPException(403, str(exc)) from exc
    except RevokedError as exc:
        raise HTTPException(403, str(exc)) from exc
    return {"token": token}


@app.post("/call")
def call(
    body: dict[str, Any] = Body(...),
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    child_cred = _bearer(authorization)
    try:
        return gateway.handle_call(
            child_cred,
            body["tool_id"],
            body["op"],
            body.get("args"),
        )
    except jwt.InvalidTokenError as exc:
        raise HTTPException(401, f"invalid credential: {exc}") from exc
    except DenyError as exc:
        raise HTTPException(403, {"reason": exc.reason, "pre_action": exc.pre_action}) from exc
