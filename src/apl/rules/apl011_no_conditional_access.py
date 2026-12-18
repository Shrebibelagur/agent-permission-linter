"""APL-011 no Conditional Access: no enforced policy targets a linked app's service principal.

Conditional Access for workload identities needs a Workload Identities Premium licence and only
applies to single-tenant service principals, so multi-tenant apps, managed identities and agent
identities are skipped, never flagged. Report-only and disabled policies do not count. A policy that
selects service principals by attribute filter cannot be evaluated here, so when one is enforced the
finding is review_required. Policies assigned through a group are not enforced for a service
principal, so only direct includes count. Unknown policy data is a skip, never a finding.
"""

from __future__ import annotations

from apl.models import (
    ConditionalAccessPolicy,
    EntraApp,
    Evidence,
    Finding,
    Inventory,
    RuleResult,
    Severity,
)
from apl.rules.base import (
    ASI03,
    ENTRA_ORIGIN,
    app_ref,
    app_subject,
    entra_targets,
    make_finding,
    skip,
)

RULE_ID = "APL-011"
ALL_SERVICE_PRINCIPALS = "serviceprincipalsinmytenant"  # Graph special value, compared lower-case
POLICIES_POINTER = "/identity/conditionalAccess/policies"


def _targets(policy: ConditionalAccessPolicy, sp_id: str) -> bool:
    apps = policy.conditions.client_applications
    if apps is None:
        return False
    sp = sp_id.lower()
    if sp in {x.lower() for x in apps.exclude_service_principals}:
        return False
    included = {x.lower() for x in apps.include_service_principals}
    return sp in included or ALL_SERVICE_PRINCIPALS in included


def _finding(server: str, app: EntraApp, origin: str, unevaluated_filter: bool) -> Finding:
    note = (
        "an enforced policy selects service principals by filter, which this scan does not evaluate"
        if unevaluated_filter
        else "no enabled policy includes this service principal"
    )
    return make_finding(
        RULE_ID,
        "No enforced Conditional Access policy targets this service principal",
        Severity.LOW,
        server,
        status="review_required" if unevaluated_filter else "violation",
        required=["an enforced Conditional Access policy that targets this service principal"],
        evidence=[Evidence(source=origin, pointer=POLICIES_POINTER, note=note, app=app_ref(app))],
        fix=(
            f"Add a Conditional Access policy for workload identities that targets "
            f"'{app.display_name or app.app_id}' directly (for example by location or risk, with "
            "grant control Block). This needs a Workload Identities Premium licence; without one, "
            "record why the app has no such control."
        ),
        confidence=0.5 if unevaluated_filter else 0.8,
        confidence_reason=(
            "an enforced policy uses a service principal filter that was not evaluated"
            if unevaluated_filter
            else "all Conditional Access policies were read; none enforced one targets this app"
        ),
        mappings=[ASI03],
    )


def check(inv: Inventory) -> RuleResult:
    res = RuleResult()
    origin = ENTRA_ORIGIN.get(inv.entra_source or "", "entra")
    policies = inv.conditional_access_policies
    enforced = [p for p in policies or [] if p.is_enforced]
    filtered = any(p.has_service_principal_filter for p in enforced)
    for srv in inv.servers:
        apps, skips = entra_targets(inv, srv, RULE_ID, "Conditional Access data")
        res.skips.extend(skips)
        for app in apps:
            subject = app_subject(srv.name, app)
            sp_id = app.service_principal_id
            if (
                sp_id is None
                or app.application_object_id is None
                or app.service_principal_type != "Application"
            ):
                res.skips.append(
                    skip(
                        RULE_ID,
                        subject,
                        "a single-tenant application service principal (Conditional Access for "
                        "workload identities does not cover managed identities, multi-tenant "
                        "apps or agent identities)",
                    )
                )
                continue
            if policies is None:
                res.skips.append(
                    skip(
                        RULE_ID,
                        subject,
                        "Conditional Access policies (Graph refused the request or returned "
                        "data this scan could not read; needs Policy.Read.All)",
                    )
                )
                continue
            res.ran(RULE_ID, subject)
            if not any(_targets(p, sp_id) for p in enforced):
                res.findings.append(_finding(srv.name, app, origin, filtered))
    return res