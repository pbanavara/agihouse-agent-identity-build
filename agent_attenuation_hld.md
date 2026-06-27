# Agent Guardrail — High-Level Design

**Precursor to:** `agent_attenuation_lld.md` (wire-level detail).

---

## 1. Problem

Enterprise agents go rogue. Sometimes they're hijacked (prompt injection), sometimes
they just malfunction — but either way it shows up the same way: **as behavior outside
the agent's lane.** A read-only agent attempts a write. An agent scoped to internal data
tries to send something outside. The agent does something it was never supposed to do.

That's the whole problem, stated plainly:

> An agent declared for one job executes a different, more dangerous one.

## 2. Solution

Declare each agent's lane, and **block any execution outside it — before the side effect
fires.**

- A read-only agent that calls a write path is stopped at the call, pre-write.
- The block is enforced at a gateway the agent **cannot bypass**, so it holds even when
  the agent is fully compromised.
- The agent's conformance is surfaced as a **trust score** — the visible signal — but
  the score is the dashboard, not the defense. The defense is the deny.

That's it. Everything below is in service of those two sentences.

---

## 3. Why this needs real design (and isn't just an allow-list)

Three details make it non-trivial. Each maps to one mechanism.

| Detail | Why it bites | Mechanism |
|---|---|---|
| A "read" tool can secretly write | blocking by tool *name* is defeated by the first misleadingly-named tool | block on **declared effect**, not name |
| Agents spawn agents | a child could grant itself more than the parent had | a child's lane can only **narrow**, never widen |
| The agent itself can be compromised | a self-checking agent just lies | enforce at a **gateway outside the agent's control** |

---

## 4. How it works

```
            ┌──────────────┐
            │   REGISTRY   │  declares each agent's lane (its allowed effects),
            │  (+ spawn)   │  signs it, holds tool effect-declarations
            └──────┬───────┘
   spawn:          │ issues signed lane
   child ⊆ parent  ▼
 parent ──spawn──► child ──tool call──► ┌──────────┐
                                        │ GATEWAY  │──► tools
                                        │ (blocks) │
                                        └────┬─────┘
                                             │ traces
                                             ▼
                                        trust score
```

- **Registry** — declares and signs each agent's lane. Holds what each *tool* actually
  does (its declared effects). Root of trust.
- **Spawn** — when an agent spawns a child, the child's lane must be a subset of the
  parent's. Enforced at issue time.
- **Gateway** — every tool call passes through it. It looks up what the call *actually
  does* (declared effect) and blocks it if that's outside the agent's lane. Blocks
  **before** the side effect fires.
- **Trust score** — built from the trace of allowed/blocked calls. The visible signal;
  not in the block path.

---

## 5. The lane (what "allowed to do" means)

A lane is written in terms of **effects**, not tool names:

```
lane = { reads: {...}, writes: {...}, egress: true/false }
```

A tool declares its own effects when it registers. The gateway maps each call → the
tool's declared effects → the agent's lane. A read-only agent (`writes: {}`) calling a
tool that declares a write is blocked — even if the tool is *named* `read_*`. This is
what closes the "a read can secretly write" hole.

**Spawning narrows the lane:** `child.lane ⊆ parent.lane`. Checked once, at spawn. By
induction every agent in the tree stays within the original grant — so nothing ever has
to re-validate the whole chain.

---

## 6. The two properties that make the block trustworthy

- **Signed** — an agent can't forge itself a wider lane.
- **Enforced outside the agent** — the gateway holds and checks the lane, so a
  compromised agent can't skip the check. A signed lane checked by the agent itself would
  be worthless; the enforcer must be the thing brokering the side effect, not the thing
  requesting it.

Both are required, and they're independent.

---

## 7. Trust score — the visible layer

The score is how a human *sees* conformance; the deny is what *enforces* it. Three tiers,
in order of when they earn their keep:

1. **Conformance** — does the call fit the declared lane? Deterministic, works on day
   one, this is the **hard block**.
2. **Anomaly** — once there's a fleet, does this agent deviate from how its peers behave?
   Advisory flag, not a hard block.
3. **Judge** — an LLM reviews the genuinely ambiguous cases. Fallback only (it's slow and
   itself hijackable), never the spine.

The signed lane is the anchor the later tiers are measured against, so conformance never
goes away even once anomaly detection is live.

---

## 8. Scope

**Demo:** registry + spawn (subset check) + gateway (effect-typed block) + the deny path.
Three moments prove it: a read-only child spawned correctly; a compromised child refused
when it tries to spawn a wider grandchild; a read-only agent blocked when it calls a
secretly-writing tool. (See LLD §9.)

**Deferred:** call-budget accounting across a spawn tree; theft-proof credentials
(proof-of-possession); cross-org / offline mode; the anomaly + judge scoring tiers.

**Non-goal:** stopping prompt injection itself. We assume the agent *can* be made to want
the wrong thing; we make sure it can't *do* the wrong thing.

---

## 9. One honest limit

The framework guarantees an agent stays in its declared lane. It does **not** decide
whether the lane was drawn correctly. If you grant a lane too wide, a hijacked-but-in-lane
agent is still dangerous. Drawing tight, correct lanes per task is a real open problem —
but it's separate from this, and this is the part that's buildable and solid.
