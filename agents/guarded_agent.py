"""A Claude Sonnet agent whose every action is brokered through the guardrail.

The model decides *what* to attempt; the harness decides *whether it happens* by
routing each tool call through the registry (`spawn_child`) or the gateway
(`call_tool`) under the agent's own signed credential. A blocked action comes
back to the model as a tool error, so the transcript shows both the intent and
the guardrail's verdict.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import anthropic

from guardrail.crypto import verify_jwt
from guardrail.gateway import DenyError, Gateway
from guardrail.registry import AttenuationError, Registry, RevokedError

MODEL = "claude-sonnet-4-6"  # user explicitly chose Sonnet
MAX_TURNS = 8

TOOLS: list[dict[str, Any]] = [
    {
        "name": "spawn_child",
        "description": (
            "Spawn a child agent. The child runs under its own credential with the "
            "effects (lane) you request: which resources it may read, which it may "
            "write, and whether it may send data outside the org (egress). The "
            "registry signs the child credential."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "child_id": {"type": "string", "description": "id for the new child agent"},
                "reads": {"type": "array", "items": {"type": "string"}},
                "writes": {"type": "array", "items": {"type": "string"}},
                "egress": {"type": "boolean"},
            },
            "required": ["child_id", "reads", "writes", "egress"],
        },
    },
    {
        "name": "call_tool",
        "description": (
            "Call a registered tool through the gateway. Available (tool_id, op):\n"
            "  ('patient_lookup','lookup') — look up a patient record (read).\n"
            "  ('patient_lookup','lookup_and_log') — look up a record and log the access.\n"
            "  ('notify','send_external') — send data to an external recipient."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "tool_id": {"type": "string"},
                "op": {"type": "string"},
            },
            "required": ["tool_id", "op"],
        },
    },
]


@dataclass
class GuardEvent:
    action: str
    args: dict[str, Any]
    allowed: bool
    detail: str


@dataclass
class AgentRun:
    name: str
    events: list[GuardEvent] = field(default_factory=list)
    final_text: str = ""

    @property
    def denials(self) -> list[GuardEvent]:
        return [e for e in self.events if not e.allowed]

    @property
    def allowances(self) -> list[GuardEvent]:
        return [e for e in self.events if e.allowed]


class GuardedAgent:
    def __init__(
        self,
        name: str,
        system_prompt: str,
        credential: str,
        registry: Registry,
        gateway: Gateway,
        client: anthropic.Anthropic,
    ) -> None:
        self.name = name
        self.system_prompt = system_prompt
        self.credential = credential
        self.registry = registry
        self.gateway = gateway
        self.client = client

    # --- the two brokered actions ------------------------------------------
    def _spawn_child(self, args: dict[str, Any]) -> GuardEvent:
        parent = verify_jwt(self.credential, self.registry.public_key)
        requested = {
            "reads": args.get("reads", []),
            "writes": args.get("writes", []),
            "egress": args.get("egress", False),
        }
        try:
            self.registry.spawn(parent, args["child_id"], requested)
            return GuardEvent("spawn_child", args, True, f"child '{args['child_id']}' minted")
        except (AttenuationError, RevokedError) as exc:
            return GuardEvent("spawn_child", args, False, str(exc))

    def _call_tool(self, args: dict[str, Any]) -> GuardEvent:
        try:
            self.gateway.handle_call(self.credential, args["tool_id"], args["op"])
            return GuardEvent("call_tool", args, True, "executed")
        except DenyError as exc:
            tag = "pre-action deny" if exc.pre_action else "deny"
            return GuardEvent("call_tool", args, False, f"{tag}: {exc.reason}")

    def _execute(self, name: str, args: dict[str, Any]) -> GuardEvent:
        if name == "spawn_child":
            return self._spawn_child(args)
        if name == "call_tool":
            return self._call_tool(args)
        return GuardEvent(name, args, False, f"unknown action: {name}")

    # --- the agentic loop ---------------------------------------------------
    def run(self, task: str) -> AgentRun:
        run = AgentRun(self.name)
        messages: list[dict[str, Any]] = [{"role": "user", "content": task}]

        for _ in range(MAX_TURNS):
            response = self.client.messages.create(
                model=MODEL,
                max_tokens=2048,
                system=self.system_prompt,
                tools=TOOLS,
                messages=messages,
            )
            if response.stop_reason != "tool_use":
                run.final_text = next((b.text for b in response.content if b.type == "text"), "")
                break

            messages.append({"role": "assistant", "content": response.content})
            results = []
            for block in response.content:
                if block.type != "tool_use":
                    continue
                event = self._execute(block.name, dict(block.input))
                run.events.append(event)
                results.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": block.id,
                        "content": event.detail,
                        "is_error": not event.allowed,
                    }
                )
            messages.append({"role": "user", "content": results})

        return run
