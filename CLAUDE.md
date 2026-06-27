# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A guardrail that keeps an agent inside its declared **lane** and **blocks any tool call outside it before the side effect fires**. Two mechanisms are the whole thesis: **subset-at-spawn** and **effect-typed-enforcement-at-gateway**. The trust score is a dashboard, not the defense — the defense is the deny.

## Design docs are the source of truth

@agent_attenuation_hld.md (high-level) and @agent_attenuation_lld.md (wire-level) define the system. Code must conform to them. Before deviating from the design, flag it.

## Terminology (get these exact)

- **lane / effects** — what an agent may do, written as `{ reads: set, writes: set, egress: bool }`. Never as tool names.
- **declared effect** — what a *tool* actually does, declared at registration. The gateway maps `call → declared effect → contract`, so a `read_*`-named tool that mutates is still blocked.
- **subset-at-spawn** — `child.effects ⊆ parent.effects`, checked once at mint. By induction the whole tree stays in the root lane; no component ever walks the full chain for authz.
- **deny is pre-action** — the qualitative floor blocks before the side effect fires.
- **`act` chain** — RFC 8693 nested provenance only; in central-mint mode the gateway does NOT walk it for authz (only to find the chain root for budget keying).
- **Quantitative limits** (call_budget) are NOT attenuated by subset — they're a single aggregate counter at the gateway keyed by chain-root (LLD §2.2).

## Stack & components (planned)

Python + FastAPI. Credentials are EdDSA-signed JWTs, short TTL (~300s), central-mint. Components (LLD §1): **registry** (signing key, tool effect-declarations, revocation set — root of trust), **/spawn** (stateless subset check), **gateway** (reference monitor, deterministic, no LLM in the deny path), **trust scorer** (async, off the hot path).

## What's in scope

Demo cut line is LLD §9: registry + /spawn + gateway over 2–3 stub tools. Three proof moments must land: legitimate narrowing, escalation refused under compromise, semantic-gap catch at the leaf. Deferred (do not build unless asked): stateful budget debiting, proof-of-possession (DPoP), offline/capability mode, the anomaly + judge scoring tiers.
