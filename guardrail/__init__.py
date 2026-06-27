"""Agent Guardrail — keep an agent inside its declared lane.

Two mechanisms are the whole thesis (see ../agent_attenuation_lld.md):
  - subset-at-spawn:                child.effects ⊆ parent.effects, checked once at mint
  - effect-typed-enforcement:       the gateway blocks on a tool's *declared* effect,
                                    not its name, before the side effect fires.
"""
