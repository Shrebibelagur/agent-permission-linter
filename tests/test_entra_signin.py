"""Sign-in evidence: beta read, optional permission, never a verdict."""

import httpx
import pytest

from apl.collectors.entra import (
    SIGN_IN_UNREADABLE,
    EntraSnapshot,
    GraphClient,
    ReadOnlyViolation,
    _add_sign_ins,
    _sign_in,
)
from apl.models import EntraApp

APP1 = "a1a1a1a1-0000-4000-8000-000000000001"
APP2 = "a2a2a2a2-0000-4000-8000-000000000002"
APP3 = "a3a3a3a3-0000-4000-8000-000000000003"
SP = "c1c1c1c1-0000-4000-8000-000000000001"


def client(handler, seen=None):
    def wrapped(request):
        if seen is not None:
            seen.append(request)
        return handler(request)

    return GraphClient(lambda: "t", httpx.MockTransport(wrapped), sleep=lambda _s: None)


def ok(rows):
    return lambda _r: httpx.Response(200, json={"value": rows})


def test_reads_the_beta_report_filtered_to_one_app():
    seen = []
    row = {
        "appId": APP1,
        "lastSignInActivity": {"lastSignInDateTime": "2026-11-02T10:00:00Z"},
        "applicationAuthenticationClientSignInActivity": {
            "lastSignInDateTime": "2026-11-01T08:30:00Z",
            "lastSignInRequestId": "ignored",
        },
        "delegatedClientSignInActivity": {"lastSignInDateTime": None},
    }
    activity, gap = _sign_in(client(ok([row]), seen), APP1)
    assert gap is None and activity is not None
    (req,) = seen
    assert req.method == "GET"
    assert f"'{APP1}'" in str(req.url) and "%27" not in str(req.url)  # id stays scrubbable
    assert req.url.path == "/beta/reports/servicePrincipalSignInActivities"
    assert req.url.params["$filter"] == f"appId eq '{APP1}'"
    assert activity.record_found and activity.last_any.isoformat().startswith("2026-11-02T10:00")
    assert activity.app_client.isoformat().startswith("2026-11-01T08:30")
    assert activity.delegated_client is None and activity.app_resource is None


def test_other_apps_rows_are_ignored():
    activity, gap = _sign_in(client(ok([{"appId": APP2, "lastSignInActivity": {}}])), APP1)
    assert gap is None and activity is not None and activity.record_found is False


def test_no_record_is_not_a_verdict():
    activity, gap = _sign_in(client(ok([])), APP1)
    assert gap is None
    assert activity.record_found is False and activity.last_any is None


@pytest.mark.parametrize("status", [403, 404])
def test_refusal_is_no_data_with_the_permission_named(status):
    activity, gap = _sign_in(client(lambda _r: httpx.Response(status)), APP1)
    assert activity is None and gap == SIGN_IN_UNREADABLE
    assert "AuditLog.Read.All" in gap and "optional" in gap


def test_server_trouble_is_no_data_not_a_crash():
    activity, gap = _sign_in(client(lambda _r: httpx.Response(400)), APP1)
    assert activity is None and gap and "beta" in gap


def test_unparseable_date_is_no_data_and_does_not_echo_it():
    row = {"appId": APP1, "lastSignInActivity": {"lastSignInDateTime": "not a date SECRETISH"}}
    activity, gap = _sign_in(client(ok([row])), APP1)
    assert activity is None and gap == "sign-in activity could not be parsed"


def test_app_id_that_is_not_a_guid_makes_no_request():
    seen = []
    activity, gap = _sign_in(client(ok([]), seen), "x' or 1 eq 1")
    assert activity is None and gap and seen == []


def test_wording_never_says_unused_or_safe():
    texts = [SIGN_IN_UNREADABLE]
    for handler in (ok([]), lambda _r: httpx.Response(400)):
        activity, gap = _sign_in(client(handler), APP1)
        texts += [gap or "", repr(activity)]
    assert not any(w in t.lower() for t in texts for w in ("unused", "safe to delete"))


def test_one_refusal_stops_the_remaining_calls():
    seen = []
    snap = EntraSnapshot(
        source="mock",
        apps={
            APP1: EntraApp(app_id=APP1, service_principal_id=SP),
            APP2: EntraApp(app_id=APP2, service_principal_id=SP),
            APP3: EntraApp(app_id=APP3),
        },
    )
    _add_sign_ins(client(lambda _r: httpx.Response(403), seen), snap)
    assert len(seen) == 1
    assert snap.apps[APP1].sign_in_gap == SIGN_IN_UNREADABLE
    assert snap.apps[APP2].sign_in_gap == SIGN_IN_UNREADABLE
    assert "no enterprise application" in snap.apps[APP3].sign_in_gap
    assert all(a.sign_in is None for a in snap.apps.values())


def test_a_hostile_host_is_still_refused():
    def to_elsewhere(_r):
        return httpx.Response(200, json={"value": [], "@odata.nextLink": "https://evil.test/x"})

    with pytest.raises(ReadOnlyViolation):
        _sign_in(client(to_elsewhere), APP1)
