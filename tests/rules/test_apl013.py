"""Tests for APL-013 admin-consented write-level permission."""

from __future__ import annotations

from datetime import UTC, datetime

from apl.models import (
    AgentSpec,
    EntraApp,
    Evidence,
    Inventory,
    MCPServer,
    Transport,
)
from apl.rules import apl013_unreviewed_admin_consent as rule


def _server(name: str = "mail", apps: list[EntraApp] | None = None) -> MCPServer:
    return MCPServer(
        name=name,
        transport=Transport.STDIO,
        evidence=Evidence(source="fixture"),
        entra_apps=apps or [],
    )


def _app(scopes: list[str], app_id: str = "a1a1a1a1-0000-4000-8000-000000000001") -> EntraApp:
    return EntraApp(
        app_id=app_id,
        display_name="test-app",
        application_object_id=app_id,
        service_principal_id="sp-" + app_id[:8],
        delegated_all_principals=scopes,
    )


def _inv(server: MCPServer, agent: AgentSpec | None = None) -> Inventory:
    return Inventory(
        agent=agent,
        servers=[server],
        generated_at=datetime(2026, 1, 1, tzinfo=UTC),
        entra_source="mock",
    )


def test_fires_on_mail_readwrite_admin_consent():
    app = _app(["Mail.ReadWrite"])
    result = rule.check(_inv(_server(apps=[app])))
    assert len(result.findings) == 1
    assert result.findings[0].rule_id == "APL-013"


def test_fires_on_files_readwrite_all():
    app = _app(["Files.ReadWrite.All"])
    result = rule.check(_inv(_server(apps=[app])))
    assert len(result.findings) == 1


def test_fires_on_sites_fullcontrol():
    app = _app(["Sites.FullControl.All"])
    result = rule.check(_inv(_server(apps=[app])))
    assert len(result.findings) == 1


def test_does_not_fire_on_mail_read():
    app = _app(["Mail.Read"])
    result = rule.check(_inv(_server(apps=[app])))
    assert result.findings == []


def test_does_not_fire_on_calendars_read():
    app = _app(["Calendars.Read"])
    result = rule.check(_inv(_server(apps=[app])))
    assert result.findings == []


def test_does_not_fire_on_empty_scopes():
    app = _app([])
    result = rule.check(_inv(_server(apps=[app])))
    assert result.findings == []


def test_lists_all_matching_write_scopes():
    app = _app(["Mail.ReadWrite", "Files.ReadWrite.All", "Mail.Read"])
    result = rule.check(_inv(_server(apps=[app])))
    assert len(result.findings) == 1
    granted = " ".join(result.findings[0].granted)
    assert "Mail.ReadWrite" in granted
    assert "Files.ReadWrite.All" in granted
    assert "Mail.Read (admin" not in granted

def test_fires_on_role_management_readwrite():
    app = _app(["RoleManagement.ReadWrite.Directory"])
    result = rule.check(_inv(_server(apps=[app])))
    assert len(result.findings) == 1


def test_fires_on_application_readwrite():
    app = _app(["Application.ReadWrite.All"])
    result = rule.check(_inv(_server(apps=[app])))
    assert len(result.findings) == 1