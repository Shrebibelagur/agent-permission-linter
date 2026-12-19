"""Last sign-in as evidence on findings. Never a verdict: no rule reads it and it changes no
severity, status or confidence. Microsoft does not document the time range (ASSUMPTIONS G8), so an
empty answer is worded as "no data", never as "unused" or "safe to delete"."""

from __future__ import annotations

from datetime import datetime

from apl.models import EntraApp, Evidence, Inventory, RuleResult
from apl.rules.base import ENTRA_ORIGIN

POINTER = "/beta/reports/servicePrincipalSignInActivities"
RANGE = "its time range is not documented by Microsoft"
GAP_PREFIX = "sign-in activity not read: "


def _day(when: datetime) -> str:
    return when.date().isoformat()


def sign_in_note(app: EntraApp) -> str | None:
    """One evidence line for an app, or None when sign-in data was never asked for."""
    s = app.sign_in
    if s is None:
        if not app.sign_in_gap:
            return None
        return f"Last sign-in: no data ({app.sign_in_gap.removeprefix(GAP_PREFIX)})"
    kinds = [
        ("delegated, as client", s.delegated_client),
        ("delegated, as resource", s.delegated_resource),
        ("app-only, as client", s.app_client),
        ("app-only, as resource", s.app_resource),
    ]
    seen = [(label, when) for label, when in kinds if when is not None]
    latest = s.last_any or max((when for _, when in seen), default=None)
    if latest is None:
        return (
            "Last sign-in: none found in the data Graph returned; "
            f"{RANGE}, so this says nothing about whether the app is in use"
        )
    detail = ", ".join(f"{label} {_day(when)}" for label, when in seen)
    return f"Last sign-in: {_day(latest)}" + (f" ({detail})" if detail else "") + f"; {RANGE}"


def add_sign_in_evidence(inv: Inventory, result: RuleResult) -> None:
    """Append one sign-in evidence line per linked app to each finding that names it."""
    apps = {a.app_id.lower(): a for srv in inv.servers for a in srv.entra_apps}
    origin = ENTRA_ORIGIN.get(inv.entra_source or "", "entra")
    for finding in result.findings:
        for app_id in finding.entra_app_ids:
            app = apps.get(app_id.lower())
            note = sign_in_note(app) if app else None
            if note:
                finding.evidence.append(Evidence(source=origin, pointer=POINTER, note=note))
