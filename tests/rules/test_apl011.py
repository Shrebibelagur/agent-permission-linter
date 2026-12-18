import pytest
from builders import cred, inventory, server

from apl.idmask import pseudonym
from apl.models import ConditionalAccessPolicy, CredentialKind, EntraApp, Severity
from apl.rules.apl011_no_conditional_access import check

APP_ID = "a1a1a1a1-0000-4000-8000-000000000001"
SP_ID = "a2a2a2a2-0000-4000-8000-000000000002"
OTHER_SP_ID = "a3a3a3a3-0000-4000-8000-000000000003"
REPORT_ONLY = "enabledForReportingButNotEnforced"
SP_FILTER = {"mode": "include", "rule": "attribute match"}
SUBJECT = f"mail / agent ({pseudonym('app', APP_ID)})"


def app(**kw):
    fields = {
        "app_id": APP_ID,
        "display_name": "agent",
        "application_object_id": "obj1",
        "service_principal_id": SP_ID,
        "service_principal_type": "Application",
    }
    return EntraApp(**(fields | kw))


def policy(state="enabled", include=(SP_ID,), exclude=(), **client_apps):
    return ConditionalAccessPolicy.model_validate(
        {
            "id": "p1",
            "displayName": "Block agents",
            "state": state,
            "conditions": {
                "clientApplications": {
                    "includeServicePrincipals": list(include),
                    "excludeServicePrincipals": list(exclude),
                    **client_apps,
                }
            },
            "grantControls": {"operator": "OR", "builtInControls": ["block"]},
        }
    )


def linked(*apps, policies=()):
    """`policies=None` means Conditional Access data was not collected."""
    c = cred(kind=CredentialKind.SERVICE_PRINCIPAL, entra_app_id=APP_ID)
    inv = inventory(server("mail", creds=[c]))
    inv.servers[0].entra_apps = list(apps)
    inv.entra_source = "mock"
    inv.conditional_access_policies = None if policies is None else list(policies)
    return inv


def test_positive_no_policy_at_all_is_a_low_finding():
    (f,) = check(linked(app(), policies=[])).findings
    assert f.rule_id == "APL-011" and f.status == "violation"
    assert f.severity is Severity.LOW
    assert f.subject == SUBJECT
    assert f.confidence == 0.8
    assert [e.pointer for e in f.evidence] == ["/identity/conditionalAccess/policies"]
    assert {m.id for m in f.suggested_mappings} == {"ASI03"}
    assert all(m.label == "suggested mapping" for m in f.suggested_mappings)
    assert "Workload Identities Premium" in f.fix


def test_negative_enforced_policy_that_includes_the_app():
    res = check(linked(app(), policies=[policy()]))
    assert res.findings == [] and res.skips == []
    assert [e.subject for e in res.evaluated] == [SUBJECT]


def test_negative_tenant_wide_value_covers_every_service_principal():
    res = check(linked(app(), policies=[policy(include=("ServicePrincipalsInMyTenant",))]))
    assert res.findings == []


def test_ids_compare_case_insensitively():
    assert check(linked(app(), policies=[policy(include=(SP_ID.upper(),))])).findings == []


def test_exclusion_beats_the_tenant_wide_value():
    p = policy(include=("ServicePrincipalsInMyTenant",), exclude=(SP_ID,))
    assert len(check(linked(app(), policies=[p])).findings) == 1


@pytest.mark.parametrize("state", [REPORT_ONLY, "disabled"])
def test_report_only_and_disabled_policies_do_not_count(state):
    assert len(check(linked(app(), policies=[policy(state=state)])).findings) == 1


def test_a_policy_for_another_service_principal_does_not_count():
    assert len(check(linked(app(), policies=[policy(include=(OTHER_SP_ID,))])).findings) == 1


def test_unknown_policy_data_is_a_skip_never_a_finding():
    res = check(linked(app(), policies=None))
    assert res.findings == [] and res.evaluated == []
    (s,) = res.skips
    assert s.reason.startswith("not evaluated: missing Conditional Access policies")
    assert "Policy.Read.All" in s.reason


@pytest.mark.parametrize(
    "kw",
    [
        {"service_principal_id": None},  # no enterprise app: nothing signs in
        {"application_object_id": None},  # registered in another tenant
        {"application_object_id": None, "service_principal_type": "ManagedIdentity"},
        {"service_principal_type": "ManagedIdentity"},
    ],
)
def test_apps_conditional_access_cannot_cover_are_skipped_not_flagged(kw):
    res = check(linked(app(**kw), policies=[]))
    assert res.findings == [] and res.evaluated == []
    (s,) = res.skips
    assert "single-tenant application service principal" in s.reason


def test_enforced_filter_policy_makes_the_finding_a_review():
    filtered = policy(include=(), servicePrincipalFilter=SP_FILTER)
    (f,) = check(linked(app(), policies=[filtered])).findings
    assert f.status == "review_required" and f.confidence == 0.5
    assert "filter" in f.confidence_reason


def test_report_only_filter_policy_does_not_downgrade_the_finding():
    filtered = policy(state=REPORT_ONLY, include=(), servicePrincipalFilter=SP_FILTER)
    (f,) = check(linked(app(), policies=[filtered])).findings
    assert f.status == "violation" and f.confidence == 0.8


def test_direct_cover_wins_over_an_unevaluated_filter():
    filtered = policy(include=(), servicePrincipalFilter=SP_FILTER)
    assert check(linked(app(), policies=[policy(), filtered])).findings == []


def test_skip_without_entra():
    c = cred(kind=CredentialKind.SERVICE_PRINCIPAL, entra_app_id=APP_ID)
    res = check(inventory(server("mail", creds=[c])))
    assert [s.reason for s in res.skips] == [
        "not evaluated: missing Conditional Access data (run with --entra or --entra-mock)"
    ]


def test_server_with_no_entra_link_is_out_of_scope():
    res = check(inventory(server("github", creds=[cred()]), server("local")))
    assert res.findings == [] and res.skips == [] and res.evaluated == []