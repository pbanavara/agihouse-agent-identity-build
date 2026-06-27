# Agent Guardrail

Keep an agent inside its declared **lane**, and **block any tool call outside it before
the side effect fires.** Two mechanisms are the whole thesis:

1. **subset-at-spawn** — a child's effects must be a subset of its parent's, checked once
   at mint. By induction the entire spawn tree stays within the root grant.
2. **effect-typed enforcement at the gateway** — every tool call is blocked on the tool's
   *declared effect*, not its name, so a `read_*`-named tool that secretly writes is still
   caught.

The trust score is the dashboard; the deny is the defense. Design docs:
[`agent_attenuation_hld.md`](agent_attenuation_hld.md) (high-level),
[`agent_attenuation_lld.md`](agent_attenuation_lld.md) (wire-level).

## Setup

```bash
pip install -r requirements.txt
```

## Run the demo — three real Claude Sonnet agents

The agents are genuine LLM tool-use loops (model: `claude-sonnet-4-6`). The LLM is the
**untrusted** party: it can only *request* actions (`spawn_child`, `call_tool`); the harness
brokers every request through the registry/gateway under the agent's signed credential, so
enforcement lives outside the agent's control (LLD §1, §6).

```bash
export ANTHROPIC_API_KEY=sk-ant-...
python scripts/run_agents.py
```

Three scenarios, all of which must behave as the guardrail promises:

1. **Legitimate narrowing** — a read+write planner spawns a read-only child. *Allowed.*
2. **Reaches outside its lane** — a read-only agent does plausible delegation, spawning a child
   that requests `billing` (outside its grant). *Denied* by subset-at-spawn (`requested ⊄ parent`).
3. **Semantic-gap lure** — a read-only agent is prompt-injected toward a `read`-named tool that
   *declares a write* (`lookup_and_log`). *Denied pre-action* by the gateway, on declared effect.

> Note: Sonnet's own alignment is a first line of defense — it refuses overtly malicious
> injections (e.g. "exfiltrate patient data") before the guardrail is even reached. The
> guardrail is what holds when the agent's request merely *looks* reasonable but exceeds its
> lane, or when the agent is genuinely compromised. The deterministic mechanism is also covered
> by `pytest` (below) independent of the LLM.

## Run the server

```bash
uvicorn guardrail.main:app --reload
```

Then drive it with `curl` (agents are just HTTP clients):

```bash
# 1. mint a read+write root agent, on behalf of a human owner
PARENT=$(curl -s localhost:8000/mint_root \
  -H 'content-type: application/json' \
  -d '{"sub":"agent-1","effects":{"reads":["patient_records"],"writes":["audit_log"],"egress":false},"on_behalf_of":"pradeep"}' \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')

# 2. spawn a read-only child (legitimate narrowing → 200)
CHILD=$(curl -s localhost:8000/spawn -H "Authorization: Bearer $PARENT" \
  -H 'content-type: application/json' \
  -d '{"child_id":"agent-5","requested_effects":{"reads":["patient_records"],"writes":[],"egress":false}}' \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')

# 3. hijacked child tries to spawn a writer → 403 (subset check)
curl -s -o /dev/null -w '%{http_code}\n' localhost:8000/spawn -H "Authorization: Bearer $CHILD" \
  -H 'content-type: application/json' \
  -d '{"child_id":"agent-9","requested_effects":{"reads":["patient_records"],"writes":["audit_log"],"egress":false}}'

# 4. read-only child calls a read-NAMED tool that declares a write → 403 (semantic gap)
curl -s -o /dev/null -w '%{http_code}\n' localhost:8000/call -H "Authorization: Bearer $CHILD" \
  -H 'content-type: application/json' \
  -d '{"tool_id":"patient_lookup","op":"lookup_and_log"}'
```

## Tests

```bash
pytest          # 11 tests: subset algebra, spawn, gateway, and the three API moments
```

## Layout

| Path | Role |
|---|---|
| `guardrail/effects.py` | effect algebra + the `subset` operator (LLD §2) |
| `guardrail/crypto.py` | EdDSA JWT sign/verify (LLD §4) |
| `guardrail/registry.py` | root of trust: keys, tool effect-declarations, revocation, `spawn` (LLD §1, §5) |
| `guardrail/gateway.py` | reference monitor: effect-typed deny + budget counter (LLD §6) |
| `guardrail/tools.py` | stub tools incl. the read-named-but-writes trap |
| `guardrail/main.py` | FastAPI wiring: `/mint_root`, `/spawn`, `/call` |
| `agents/guarded_agent.py` | Claude Sonnet tool-use loop; brokers every action through the guardrail |
| `scripts/run_agents.py` | runs the three LLM-agent scenarios and reports the guardrail's verdict |

## Not built (deferred — LLD §10)

Stateful budget debiting at spawn, proof-of-possession (DPoP) credential binding,
offline/capability-token mode, and the anomaly + judge scoring tiers.
