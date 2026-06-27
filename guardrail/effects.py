"""Effect algebra (LLD §2).

A lane is written in terms of *effects*, never tool names:

    effects = { reads: set<resource>, writes: set<resource>, egress: bool }

Attenuation is set containment. This is the operator that composes cleanly under
spawn, and it is the demo. Quantitative limits (call_budget) are deliberately NOT
modelled here — they are non-monotonic under fan-out and live as an aggregate
counter at the gateway instead (LLD §2.2).
"""

from __future__ import annotations

from typing import Any


def normalize(effects: dict[str, Any]) -> dict[str, Any]:
    """Coerce a partial/loose effects dict into the canonical shape."""
    return {
        "reads": list(effects.get("reads", [])),
        "writes": list(effects.get("writes", [])),
        "egress": bool(effects.get("egress", False)),
    }


def subset(child: dict[str, Any], parent: dict[str, Any]) -> bool:
    """child ⊆ parent — the single check that defends the whole tree (LLD §5, §8)."""
    return (
        set(child.get("reads", [])) <= set(parent.get("reads", []))
        and set(child.get("writes", [])) <= set(parent.get("writes", []))
        and (bool(parent.get("egress", False)) or not bool(child.get("egress", False)))
    )
