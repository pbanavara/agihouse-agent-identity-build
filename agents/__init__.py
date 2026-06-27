"""Real LLM agents (Claude Sonnet) driven through the guardrail.

The LLM is the *untrusted* agent: it can only request actions (spawn a child,
call a tool). Every request is brokered by the harness through the registry /
gateway using the agent's signed credential — the agent never holds the
enforcement path. This is the LLD's core claim under test: a genuinely
agentic (and, when hijacked, genuinely hostile) model still cannot leave its
declared lane.
"""
