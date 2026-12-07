"""Tests for anonymise_agent_spec."""

from __future__ import annotations

from apl.agent_redact import (
    JUSTIFICATION_REDACTED,
    OWNER_REDACTED,
    PURPOSE_REDACTED,
    anonymise_agent_spec,
)
from apl.models import AgentSpec, Capability, ServerPurpose


def test_none_returns_none():
    assert anonymise_agent_spec(None) is None


def test_scrubs_purpose_and_owner():
    agent = AgentSpec(
        name="release-notes-bot",
        purpose="Audit ACME Corp Q4 financial tenant",
        owner="priya.sharma@acme.com",
    )
    result = anonymise_agent_spec(agent)
    assert result.purpose == PURPOSE_REDACTED
    assert result.owner == OWNER_REDACTED


def test_preserves_name_and_data_classification():
    agent = AgentSpec(
        name="my-bot",
        purpose="something",
        data_classification="Confidential",
    )
    result = anonymise_agent_spec(agent)
    assert result.name == "my-bot"
    assert result.data_classification == "Confidential"


def test_scrubs_justifications_values_keeps_keys():
    agent = AgentSpec(
        name="bot",
        purpose="x",
        justifications={"Mail.ReadWrite": "needed for ACME inbox"},
    )
    result = anonymise_agent_spec(agent)
    assert list(result.justifications.keys()) == ["Mail.ReadWrite"]
    assert result.justifications["Mail.ReadWrite"] == JUSTIFICATION_REDACTED


def test_scrubs_server_purpose_justification():
    agent = AgentSpec(
        name="bot",
        purpose="x",
        servers=[
            ServerPurpose(
                server="mail",
                required_capabilities={Capability.READ},
                justification="read ACME invoice emails",
            )
        ],
    )
    result = anonymise_agent_spec(agent)
    assert result.servers[0].justification == JUSTIFICATION_REDACTED
    assert result.servers[0].server == "mail"
    assert Capability.READ in result.servers[0].required_capabilities


def test_leaves_owner_none_as_none():
    agent = AgentSpec(name="bot", purpose="x", owner=None)
    result = anonymise_agent_spec(agent)
    assert result.owner is None