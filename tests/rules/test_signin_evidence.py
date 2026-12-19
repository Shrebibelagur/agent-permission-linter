from datetime import UTC, datetime

import pytest
from builders import cred, inventory, server

from apl.models import CredentialKind, EntraApp, Severity, SignInActivity
from apl.rules.apl011_no_conditional_access import check
from apl.rules.signin_evidence import add_sign_in_evidence

APP_ID = "a1a1a1a1-0000-4000-8000-000000000001"
SP_ID = "a2a2a2a2-0000-4000-8000-000000000002"


def finding_for(**kw):
    app = EntraApp(
        app_id=APP_ID,
        display_name="agent",
        application_object_id="obj1",
        service_principal_id=SP_ID,
        service_principal_type="Application",
        **kw,
    )
    c = cred(kind=CredentialKind.SERVICE_PRINCIPAL, entra_app_id=APP_ID)
    inv = inventory(server("mail", creds=[c]))
    inv.servers[0].entra_apps = [app]
    inv.entra_source = "mock"
    inv.conditional_access_policies = []
    res = check(inv)
    add_sign_in_evidence(inv, res)
    (f,) = res.findings
    return f


def when(day):
    return datetime(2026, 11, day, 9, 0, tzinfo=UTC)


def test_data_becomes_one_evidence_line_with_the_range_caveat():
    f = finding_for(sign_in=SignInActivity(last_any=when(2), app_client=when(1)))
    assert len(f.evidence) == 2
    note = f.evidence[-1].note
    assert note.startswith("Last sign-in: 2026-11-02")
    assert "app-only, as client 2026-11-01" in note
    assert "not documented by Microsoft" in note


def test_a_gap_is_no_data_with_its_reason():
    f = finding_for(
        sign_in_gap=(
            "sign-in activity not read: Graph refused it (optional; needs AuditLog.Read.All)"
        ),
    )
    note = f.evidence[-1].note
    assert note.startswith("Last sign-in: no data (Graph refused it")
    assert "AuditLog.Read.All" in note


def test_nothing_asked_nothing_added():
    assert len(finding_for().evidence) == 1


def test_no_record_is_not_called_unused():
    f = finding_for(sign_in=SignInActivity(record_found=False))
    note = f.evidence[-1].note
    assert note.startswith("Last sign-in: none found")
    assert "not documented" in note


@pytest.mark.parametrize(
    "kw",
    [
        {"sign_in": SignInActivity(record_found=False)},
        {"sign_in": SignInActivity(last_any=when(2))},
        {"sign_in_gap": "sign-in activity could not be parsed"},
    ],
)
def test_evidence_never_changes_the_verdict_or_says_unused(kw):
    f = finding_for(**kw)
    assert f.severity is Severity.LOW and f.status == "violation" and f.confidence == 0.8
    text = " ".join(e.note or "" for e in f.evidence).lower()
    assert "unused" not in text and "safe to delete" not in text
