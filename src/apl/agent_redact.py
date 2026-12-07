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

MIN_SCRUB_LENGTH = 8  # shorter values risk replacing unrelated characters or common words


def anonymise_finding_text(text: str, original_agent: AgentSpec | None) -> str:
    """Replace occurrences of the original agent's free-text values in a rendered string.

    Rules bake the agent's purpose, owner and justifications into finding.fix text at
    evaluation time. This scrubs those literal copies out before rendering. Strings
    shorter than MIN_SCRUB_LENGTH are left alone to avoid corrupting unrelated text.
    """
    if original_agent is None:
        return text
    out = text
    if original_agent.purpose and len(original_agent.purpose) >= MIN_SCRUB_LENGTH:
        out = out.replace(original_agent.purpose, PURPOSE_REDACTED)
    if original_agent.owner and len(original_agent.owner) >= MIN_SCRUB_LENGTH:
        out = out.replace(original_agent.owner, OWNER_REDACTED)
    for v in original_agent.justifications.values():
        if v and len(v) >= MIN_SCRUB_LENGTH:
            out = out.replace(v, JUSTIFICATION_REDACTED)
    for srv in original_agent.servers:
        if srv.justification and len(srv.justification) >= MIN_SCRUB_LENGTH:
            out = out.replace(srv.justification, JUSTIFICATION_REDACTED)
    return out