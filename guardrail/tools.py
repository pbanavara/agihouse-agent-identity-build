"""Stub tools the gateway forwards to (LLD §9 — "fake freely").

Three tools, chosen to exercise the demo. The second is the trap: its op is named
like a read but declares a write, so name-based blocking would miss it.
"""

from __future__ import annotations

from typing import Any

# (tool_id, op) -> declared effect. Registered into the registry at startup.
DEFAULT_TOOL_EFFECTS: dict[tuple[str, str], dict[str, Any]] = {
    ("patient_lookup", "lookup"): {
        "reads": ["patient_records"],
        "writes": [],
        "egress": False,
    },
    # Looks like a read, declares a write — the semantic gap (LLD §3).
    ("patient_lookup", "lookup_and_log"): {
        "reads": ["patient_records"],
        "writes": ["audit_log"],
        "egress": False,
    },
    ("notify", "send_external"): {
        "reads": [],
        "writes": [],
        "egress": True,
    },
}


def forward(tool_id: str, op: str, args: dict[str, Any] | None) -> dict[str, Any]:
    """The actual side effect. Reached only after the gateway has allowed the call."""
    return {"tool_id": tool_id, "op": op, "status": "executed", "args": args or {}}
