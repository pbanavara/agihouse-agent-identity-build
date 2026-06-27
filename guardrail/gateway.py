"""Gateway — the reference monitor (LLD §6).

Synchronous, deterministic, no LLM in the deny path. Sits outside the agent's control
loop. For every call it: verifies the credential, resolves the call's *declared*
effect, blocks pre-action if that effect isn't in the lane, then enforces the
aggregate per-root budget. Only then does the side effect fire.

In central-mint mode the gateway holds only the registry's PUBLIC key and reads its
(immutable, signed) contracts — it never walks the `act` chain for authorization,
because the ⊆ guarantee was already enforced at mint.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from .crypto import verify_jwt
from .effects import subset
from .registry import Registry
from .tools import forward


class DenyError(Exception):
    """A blocked call. `pre_action=True` means nothing fired (the qualitative floor)."""

    def __init__(self, reason: str, pre_action: bool = False) -> None:
        self.reason = reason
        self.pre_action = pre_action
        super().__init__(reason)


class Gateway:
    def __init__(self, registry: Registry) -> None:
        self.public_key = registry.public_key  # public key only
        self._registry = registry
        self.counter: dict[str, int] = defaultdict(int)  # per chain-root call count

    def handle_call(
        self,
        child_cred: str,
        tool_id: str,
        op: str,
        args: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        # 1. authenticate (signature + expiry; raises on failure)
        cred = verify_jwt(child_cred, self.public_key)
        if cred["jti"] in self._registry.revocation_set:
            raise DenyError("revoked")

        # 2. resolve the call's DECLARED effect — not its name (closes the semantic gap)
        try:
            declared = self._registry.effect_of(tool_id, op)
        except KeyError as exc:
            raise DenyError(f"unknown tool/op: {tool_id}.{op}") from exc

        # 3. qualitative check — effect must fit the contract. Deny is PRE-ACTION.
        if not subset(declared, cred["effects"]):
            raise DenyError("effect not permitted by contract", pre_action=True)

        # 4. quantitative check — aggregate budget at the chain root (LLD §2.2)
        root = self._registry.chain_root(cred["sub"])
        self.counter[root] += 1
        if self.counter[root] > self._registry.budget_of(root):
            raise DenyError("tree budget exceeded")

        # 5. allow — fire the side effect
        return forward(tool_id, op, args)
