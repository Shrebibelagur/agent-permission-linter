"""APL-013 admin-consented write-level permission without a review cadence.

Flags Entra apps that hold at least one admin-consented delegated permission at write level
(ReadWrite, Send, FullControl, etc.) across sensitive Graph namespaces. Admin consent is
tenant-wide and does not expire; write-level permissions in particular can modify data
across every user in the tenant, and quietly outlive their original purpose. Read-only
admin consents are not flagged by this rule.

Severity is medium: the rule cannot see whether an off-system review process exists, so false
positives are expected. Users who want stricter CI gates should pair with --strict (which does
not currently alter this rule's severity, but that is a future refinement).

Rationale: Microsoft's own guidance recommends a periodic review cadence (often 90 days) for
admin-consented permissions. Most tenants have no such process. This rule surfaces the apps
where that gap matters most.

See ASSUMPTIONS R16 for consent-related assumptions.
"""

from __future__ import annotations

from apl.models import EntraApp, Evidence, Finding, Inventory, RuleResult, Severity
from apl.rules.base import (
    ASI03,
    ENTRA_ORIGIN,
    NHI5,
    app_label,
    app_ref,
    entra_targets,
    make_finding,
)

RULE_ID = "APL-013"

# Write-level admin-consented permissions. Read-only admin consents (Calendars.Read, Files.Read)
# are intentional configuration choices that don't need recurring review on well-managed apps.
# Write/send/full-control permissions always deserve periodic re-justification.
_HIGH_IMPACT_PREFIXES = (
    # Data write permissions
    "Mail.ReadWrite",
    "Mail.Send",
    "Files.ReadWrite",
    "Directory.ReadWrite",
    "Group.ReadWrite",
    "User.ReadWrite",
    "Calendars.ReadWrite",
    "Sites.ReadWrite",
    "Sites.FullControl",
    "Sites.Manage",
    "Contacts.ReadWrite",
    "ChannelMessage.Send",
    "Chat.ReadWrite",
    "TeamMember.ReadWrite",
    # Tier 1: tenant-governance permissions. Admin consent on any of these effectively
    # gives the grantee a privilege-escalation path across the whole tenant.
    "Application.ReadWrite",
    "AppRoleAssignment.ReadWrite",
    "RoleManagement.ReadWrite",
    "DelegatedPermissionGrant.ReadWrite",
    "OAuth2PermissionGrant.ReadWrite",
    "Policy.ReadWrite",
    "Domain.ReadWrite",
)


def _high_impact(scope: str) -> bool:
    return any(scope.startswith(p) for p in _HIGH_IMPACT_PREFIXES)


def _finding(server: str, app: EntraApp, scopes: list[str], origin: str) -> Finding:
    scope_list = ", ".join(sorted(scopes))
    return make_finding(
        RULE_ID,
        "Admin-consented tenant-wide permission needs periodic review",
        Severity.MEDIUM,
        server,
        granted=[f"{s} (admin consent, all users)" for s in sorted(scopes)],
        required=["periodic review evidence"],
        evidence=[
            Evidence(
                source=origin,
                pointer="/oauth2PermissionGrants",
                note=(
                    f"{app_label(app)}: admin-consented tenant-wide delegated permission(s): "
                    f"{scope_list}. These are granted on behalf of all users and do not expire."
                ),
                app=app_ref(app),
            )
        ],
        fix=(
            f"Review '{app.display_name or app.app_id}' for the high-impact admin-consented "
            f"permissions: {scope_list}. Confirm the consent is still needed, scope it down, "
            "or revoke. Record the review date in your tenant's access-review workflow."
        ),
        confidence=0.85,
        confidence_reason=(
            "admin-consented delegated permission read directly from Graph; "
            "high-impact prefix matched"
        ),
        mappings=[NHI5, ASI03],
    )


def check(inv: Inventory) -> RuleResult:
    res = RuleResult()
    origin = ENTRA_ORIGIN.get(inv.entra_source or "", "entra")
    for srv in inv.servers:
        apps, skips = entra_targets(inv, srv, RULE_ID, "granted permissions")
        res.skips.extend(skips)
        for app in apps:
            from apl.rules.base import app_subject
            res.ran(RULE_ID, app_subject(srv.name, app))
            high_impact_admin = sorted(
                {s for s in app.delegated_all_principals if _high_impact(s)}
            )
            if high_impact_admin:
                res.findings.append(_finding(srv.name, app, high_impact_admin, origin))
    return res