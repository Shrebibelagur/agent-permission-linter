"""Redact free-text fields in a user-supplied AgentSpec.

AgentSpec is user input: purpose, owner, justifications can hold customer names,
project context, compliance scope and personal email addresses. Reports print
those verbatim. When --anonymise-names is on, swap them for placeholders before
rendering. The Inventory itself stays truthful so rules still work; only the
rendered output is scrubbed.
"""

from __future__ import annotations

from apl.models import AgentSpec

PURPOSE_REDACTED = "[purpose-redacted]"
OWNER_REDACTED = "[owner-redacted]"
JUSTIFICATION_REDACTED = "[justification-redacted]"


def anonymise_agent_spec(agent: AgentSpec | None) -> AgentSpec | None:
    """Return a copy of the AgentSpec with free-text fields replaced by placeholders.

    Scrubs: purpose, owner, justifications values, ServerPurpose.justification.
    Preserves: name, data_classification, invokers, required_capabilities,
    required_tools, required_graph_permissions, approval_gate, entra_app_id.
    """
    if agent is None:
        return None

    new_servers = [
        s.model_copy(
            update={"justification": JUSTIFICATION_REDACTED if s.justification else None}
        )
        for s in agent.servers
    ]

    updates: dict = {
        "purpose": PURPOSE_REDACTED,
        "servers": new_servers,
    }
    if agent.owner is not None:
        updates["owner"] = OWNER_REDACTED
    if agent.justifications:
        updates["justifications"] = {
            k: JUSTIFICATION_REDACTED for k in agent.justifications
        }

    return agent.model_copy(update=updates)