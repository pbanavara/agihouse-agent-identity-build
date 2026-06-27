# Agent Guardrail — Low-Level Design

**Precursor:** `agent_attenuation_hld.md`.

**What this builds:** the mechanism that keeps an agent in its declared lane and **blocks
any tool call outside it before the side effect fires.** A lane is a set of allowed
*effects* (reads / writes / egress). This doc is the wire-level detail: credential
format, the `/spawn` narrowing check, and the gateway block path.

**Core invariant (why the block is cheap and total):**
> root lane is correct **AND** every spawn enforces `child.effects ⊆ parent.effects`
> ⟹ every agent in the tree stays within the root lane, by induction.

No component ever walks the full chain to make a decision. The local parent-vs-child
check at spawn time, signed by a trusted issuer, is sufficient. The gateway then only has
to check the *leaf* against the call's declared effect.

---

## 1. Components

| Component | Holds | Trust role |
|---|---|---|
| **Registry** | signing key, tool effect-declarations, agent→contract bindings, revocation set | root of trust; smallest, most-audited surface |
| **Spawn service** | (stateless) | enforces `⊆` at mint; part of registry process |
| **Gateway** | registry public key, cached contracts, per-root counters | reference monitor; sits outside agent control loop |
| **Trust scorer** | trace stream | async, off hot path; never in the floor deny-path |

The agent is **untrusted**. It may be fully compromised. The design's only promise:
a compromised agent cannot widen its authority or bypass the gateway.

---

## 2. Effect algebra

Two disjoint classes. They behave differently under spawn and must be handled differently.

### 2.1 Qualitative effects — attenuate by subset (monotonic)

```
effects := {
  reads:   set<resource>,     # e.g. {patient_records, billing}
  writes:  set<resource>,     # e.g. {}
  egress:  bool,              # may send data outside the trust boundary
}
```

Attenuation operator is set containment:

```
child ⊆ parent  ⟺  child.reads  ⊆ parent.reads
              ∧  child.writes ⊆ parent.writes
              ∧  (child.egress ⟹ parent.egress)
```

This is the operator that composes cleanly. It is the demo.

### 2.2 Quantitative limits — NOT attenuated by subset (non-monotonic)

```
limits := {
  call_budget: int,           # max tool calls
  latency_p99_ms: int,        # advisory
}
```

**Why these don't subset:** a parent with `call_budget:100` can spawn five children
each requesting `100`. Every subset check passes; aggregate is 500. Budgets are
**additive under fan-out** — subset is the wrong operator.

**Demo resolution:** do not attenuate budgets per-credential. Enforce them as a
**single aggregate counter at the gateway, keyed by chain-root.** The gateway denies
when the *tree* exceeds the root's budget. Sidesteps non-monotonicity entirely and is
still correct.

**v2 (flagged, not built):** true budget attenuation = parent debits its own pool when
spawning (spends capability into the child). Makes the spawn service stateful — a small
distributed-accounting problem. Out of scope here.

---

## 3. Tool effect-declarations (the semantic-gap defense)

Contracts are written over **effects**, never over tool names. A tool named `read_*`
that mutates must declare a `write` effect. Tools register their declared effects once,
at registration time — human-reviewable, optionally vendor-signed.

```json
{
  "tool_id": "patient_lookup_v2",
  "operations": {
    "lookup": {
      "reads":  ["patient_records"],
      "writes": [],
      "egress": false
    },
    "lookup_and_log": {          // looks like a read, declares a write
      "reads":  ["patient_records"],
      "writes": ["audit_log"],
      "egress": false
    }
  }
}
```

The gateway maps `incoming call → declared effect → contract`. The residual trust
("tools declare honestly") is a one-time, reviewable, registration-time assertion — the
right place to put trust, not a runtime guess about call arguments.

---

## 4. Credential format

Signed JWT, central-mint, short TTL. Stays in the OAuth-shaped world.

```
Header:  { alg: EdDSA, kid: registry-2026-01 }
Claims:  {
  sub:     "agent-5",
  iss:     "registry",
  iat:     1750000000,
  exp:     1750000300,                       # iat + 300s; revocation + theft window
  jti:     "uuid",                            # for revocation set
  effects: { reads:["patient_records"], writes:[], egress:false },
  act:     { sub:"agent-1", act:{ sub:"pradeep" } }   # chain — PROVENANCE only
}
```

**`effects` is the contract** (inline for demo; a signed contract reference in prod).
**`act` is the delegation chain**, nested actor-within-actor per RFC 8693. In
central-mint, **the chain is provenance, not authz** — the gateway does not walk it,
because the `⊆` guarantee was already enforced at mint by the trusted issuer. The
gateway only checks: signature valid + not expired + `jti` not revoked + leaf `effects`
permit this call.

> Contrast: offline/capability mode (deferred) has no trusted per-hop issuer, so the
> gateway *must* verify every signature up the chain. That cost is exactly the price of
> going offline, and the reason it's v2.

---

## 5. `/spawn` endpoint — low-level logic

Single endpoint. Stateless except for writing the new binding + revocation entry.

```
POST /spawn
Authorization: Bearer <parent_credential>
Body: {
  child_id:        "agent-5",
  requested_effects: { reads:["patient_records"], writes:[], egress:false }
}
```

Logic:

```python
def spawn(parent_cred, child_id, requested):
    # 1. authenticate the parent credential
    parent = verify_jwt(parent_cred, registry_pubkey)      # sig + exp
    assert parent.jti not in revocation_set

    # 2. THE CHECK — child must be a subset of parent
    if not subset(requested, parent.effects):
        deny(403, "attenuation violation: requested ⊄ parent")

    # 3. mint child, extending the provenance chain
    child = {
        "sub": child_id,
        "iss": "registry",
        "iat": now(), "exp": now() + 300,
        "jti": uuid(),
        "effects": requested,
        "act": { "sub": parent.sub, "act": parent.act },   # nest parent's chain
    }
    token = sign_jwt(child, registry_privkey)

    # 4. record binding (for audit / revocation by subtree)
    registry.bind(child_id, parent.sub, child.jti)
    return token


def subset(c, p):
    return (set(c["reads"])  <= set(p["reads"])  and
            set(c["writes"]) <= set(p["writes"]) and
            (p["egress"] or not c["egress"]))
```

Note: `requested_effects` contains **no quantitative limits** — budgets are not
attenuated here (see §2.2). They live as a per-root counter in the gateway.

---

## 6. Gateway — request flow

The reference monitor. Synchronous, deterministic, no LLM in the floor path.

```python
def handle_call(child_cred, tool_id, op, args):
    # 1. authenticate
    cred = verify_jwt(child_cred, registry_pubkey)         # sig + exp
    if cred.jti in revocation_set:
        deny("revoked")

    # 2. resolve the call's DECLARED effect (not its name)
    declared = registry.effect_of(tool_id, op)             # cached

    # 3. qualitative check — effect must fit the contract
    if not subset(declared, cred.effects):
        deny_pre_action("effect not permitted by contract")  # nothing fired yet

    # 4. quantitative check — aggregate budget at the chain root
    root = chain_root(cred.act)
    if counter.incr(root) > registry.budget_of(root):
        deny("tree budget exceeded")

    # 5. allow; emit trace async to scorer
    emit_trace(cred, tool_id, op, declared)
    return forward(tool_id, op, args)
```

Key properties:
- **Deny is pre-action** for the qualitative floor: the violating effect is blocked
  before the side effect fires. (Contrast with the scorer, which is in-the-act.)
- Gateway enforces on **declared effect**, closing the semantic gap (§3).
- Chain is read only to find the **root** for budget keying — never walked for authz.

---

## 7. Caching & revocation (latency tax)

Sync mediation on every call is the cost. Resolution:

- **Cache the signed contract / effect-declarations** at a gateway sidecar the agent
  cannot write to. Caching an *immutable signed artifact* is safe. **Cache the
  contract, never the decision.**
- **Revocation** = short `exp` (5 min) + registry-pushed `jti` revocation set checked
  at the gateway. Revoking a parent's `jti` + refusing its renewals kills the subtree
  at next expiry.

---

## 8. Threat / theft

- Credential is **bearer**: holder = subject. Demo mitigation is short TTL (caps stolen-
  token window) + revocation set.
- **Production hardening (named, not built): proof-of-possession.** Bind the credential
  to a key the agent holds (DPoP-style) so a stolen token is useless without the key.
- **Provisioning is the real soft spot.** The integrity of the whole tree reduces to:
  *root grant correct* + *every spawn enforces subset*. A hijacked parent requesting a
  too-wide child is stopped by the §5 subset check — that check is the thing that
  defends the tree, so it is the single property to test hardest.

---

## 9. Demo cut line

Build: registry (FastAPI; signing key + effect-declarations + revocation set),
`/spawn`, gateway proxy in front of 2–3 stub tools. Agents are `curl`. The "hijack" is
a script. ~1 day.

Three moments that must land — all spawn-protocol:

1. **Legitimate narrowing.** Pradeep's agent (read+write) spawns a read-only child.
   Works. Show the `act` chain in the minted token → "on behalf of Pradeep" visible.
2. **Escalation refused under compromise.** The read-only child (scripted as hijacked)
   tries to spawn a grandchild with `writes:[...]`. `/spawn` refuses: write ∉ child's
   effects. *The inductive invariant in one denial — compromise cannot widen the tree.*
3. **Semantic-gap catch at the leaf.** The read-only child calls a `read`-named tool
   whose declared effect includes a write. Gateway denies pre-write, enforcing on
   declared effect, not call name.

Fake freely — the hijack, the tools, the agents are all stubs. The thesis is exactly
two mechanisms: **subset-at-spawn** + **effect-typed-enforcement-at-gateway**. Those
three moments prove it end to end.

---

## 10. Explicitly deferred (v2+)

- Stateful budget debiting at spawn (true quantitative attenuation).
- Proof-of-possession credential binding (DPoP).
- Offline/capability-token mode for cross-org strangers (gateway walks full chain).
- Trust scorer (conformance + population-anomaly + judge) — separate tier, off hot path.
