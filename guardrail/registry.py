"""Registry + spawn service (LLD §1, §5).

Root of trust. Holds the signing key, tool effect-declarations, the revocation set,
agent→parent bindings, and per-root call budgets. `spawn` enforces the one check the
whole tree's integrity reduces to: child.effects ⊆ parent.effects.
"""

from __future__ import annotations

import time
import uuid
from typing import Any

from .crypto import generate_keypair, sign_jwt
from .effects import normalize, subset
from .tools import DEFAULT_TOOL_EFFECTS

TTL_SECONDS = 300  # iat + 300s: caps the stolen-token window; revocation backstops it.


class AttenuationError(Exception):
    """Raised when a spawn requests effects outside the parent's lane."""


class RevokedError(Exception):
    """Raised when a credential's jti is in the revocation set."""


class Registry:
    def __init__(self) -> None:
        self._private_key, self.public_key = generate_keypair()
        self.tool_effects: dict[tuple[str, str], dict[str, Any]] = dict(DEFAULT_TOOL_EFFECTS)
        self.revocation_set: set[str] = set()
        # child_sub -> (parent_sub | None, jti). None parent ⟹ chain root.
        self.bindings: dict[str, tuple[str | None, str]] = {}
        self.budgets: dict[str, int] = {}  # root_sub -> aggregate call budget

    @staticmethod
    def _now() -> int:
        return int(time.time())

    # --- tool effect-declarations (LLD §3) ----------------------------------
    def register_tool(self, tool_id: str, op: str, effects: dict[str, Any]) -> None:
        self.tool_effects[(tool_id, op)] = normalize(effects)

    def effect_of(self, tool_id: str, op: str) -> dict[str, Any]:
        return self.tool_effects[(tool_id, op)]

    # --- minting ------------------------------------------------------------
    def mint_root(
        self,
        sub: str,
        effects: dict[str, Any],
        on_behalf_of: str | None = None,
        budget: int = 100,
    ) -> str:
        """Mint a root agent credential. `on_behalf_of` is a human owner (provenance)."""
        jti = str(uuid.uuid4())
        claims = {
            "sub": sub,
            "iss": "registry",
            "iat": self._now(),
            "exp": self._now() + TTL_SECONDS,
            "jti": jti,
            "effects": normalize(effects),
            "act": {"sub": on_behalf_of} if on_behalf_of else None,
        }
        self.budgets[sub] = budget
        self.bindings[sub] = (None, jti)
        return sign_jwt(claims, self._private_key)

    def spawn(self, parent_claims: dict[str, Any], child_id: str, requested: dict[str, Any]) -> str:
        # 1. parent must not be revoked (signature/expiry already checked by caller)
        if parent_claims["jti"] in self.revocation_set:
            raise RevokedError("parent credential revoked")

        # 2. THE CHECK — child must be a subset of parent (LLD §5 step 2)
        requested = normalize(requested)
        if not subset(requested, parent_claims["effects"]):
            raise AttenuationError("attenuation violation: requested ⊄ parent")

        # 3. mint child, nesting the parent's chain as provenance (RFC 8693 `act`)
        jti = str(uuid.uuid4())
        child = {
            "sub": child_id,
            "iss": "registry",
            "iat": self._now(),
            "exp": self._now() + TTL_SECONDS,
            "jti": jti,
            "effects": requested,
            "act": {"sub": parent_claims["sub"], "act": parent_claims.get("act")},
        }
        # 4. record binding for audit / subtree revocation
        self.bindings[child_id] = (parent_claims["sub"], jti)
        return sign_jwt(child, self._private_key)

    # --- revocation & budget ------------------------------------------------
    def revoke(self, jti: str) -> None:
        self.revocation_set.add(jti)

    def budget_of(self, root: str) -> int:
        return self.budgets.get(root, 0)

    def chain_root(self, sub: str) -> str:
        """Walk bindings to the root agent — used only to key the budget counter."""
        cur = sub
        seen: set[str] = set()
        while cur not in seen:
            seen.add(cur)
            parent, _ = self.bindings.get(cur, (None, None))
            if parent is None:
                return cur
            cur = parent
        return cur
