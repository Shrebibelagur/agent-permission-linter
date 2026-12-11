"""Scan = inventory + optional Entra data + rules. The only network use is a live Entra collector
passed in by the caller. No subprocesses."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel

from apl.collectors.entra import EntraSnapshot
from apl.collectors.link import link_entra, linkable_app_ids
from apl.inventory import build_inventory
from apl.models import Inventory, RuleResult, Severity
from apl.rules import run_rules
from apl.delta import Delta

SEVERITY_ORDER: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class ScanReport(BaseModel):
    inventory: Inventory
    result: RuleResult
    delta: Delta | None = None

    def sorted_findings(self):
        return sorted(
            self.result.findings,
            key=lambda f: (-SEVERITY_ORDER[f.severity], f.rule_id, f.subject),
        )


def run_scan(
    configs: list[Path],
    agent: Path | None = None,
    tools: list[Path] | None = None,
    entra: Callable[[set[str]], EntraSnapshot] | None = None,
    now: datetime | None = None,
) -> ScanReport:
    """`now` fixes the scan time; APL-005 judges expiry against `inventory.generated_at`."""
    inv = build_inventory(configs, agent, tools)
    if now is not None:
        inv.generated_at = now
    if entra is not None:
        link_entra(inv, entra(linkable_app_ids(inv)))
    return ScanReport(inventory=inv, result=run_rules(inv))


def exceeds_threshold(report: ScanReport, fail_on: str) -> bool:
    """True if any finding (violation or review) is at or above `fail_on`. 'none' never fails."""
    if fail_on == "none":
        return False
    floor = SEVERITY_ORDER[Severity(fail_on)]
    return any(SEVERITY_ORDER[f.severity] >= floor for f in report.result.findings)

_STRICT_BUMPS: dict[str, Severity] = {
    "APL-002": Severity.HIGH,
    "APL-005": Severity.MEDIUM,
    "APL-006": Severity.HIGH,
    "APL-007": Severity.HIGH,
}

_STRICT_REVIEW_CONFIDENCE = 0.80


def apply_strict(report: ScanReport) -> ScanReport:
    """Return a new ScanReport with --strict escalations applied."""
    new_findings = []
    for f in report.result.findings:
        bumped = _STRICT_BUMPS.get(f.rule_id)
        if f.status == "violation" and bumped is not None:
            if SEVERITY_ORDER[bumped] > SEVERITY_ORDER[f.severity]:
                new_findings.append(f.model_copy(update={"severity": bumped}))
                continue
        if f.status == "review_required" and f.confidence >= _STRICT_REVIEW_CONFIDENCE:
            new_findings.append(
                f.model_copy(update={"status": "violation", "severity": Severity.LOW})
            )
            continue
        new_findings.append(f)
    new_result = report.result.model_copy(update={"findings": new_findings})
    return report.model_copy(update={"result": new_result})

class BaselineError(ValueError):
    """The --compare-against file could not be used as a baseline."""


def load_baseline(path: Path) -> ScanReport:
    """Load a prior apl JSON report. We only need the findings' IDs for delta matching;
    the rest of the baseline (inventory, limits) is ignored."""
    import json
    from datetime import UTC, datetime

    from apl.models import Finding, Inventory, RuleResult

    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise BaselineError(f"baseline not found: {path}") from None
    except OSError as e:
        raise BaselineError(f"cannot read baseline {path}: {e.strerror}") from None

    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise BaselineError(f"baseline is not valid JSON: {path}: {e.msg}") from None

    if "findings" not in data or not isinstance(data["findings"], list):
        raise BaselineError(f"baseline has no findings list: {path}")

    try:
        findings = [Finding.model_validate(f) for f in data["findings"]]
    except Exception as e:
        raise BaselineError(
            f"baseline findings could not be parsed: {path}: {type(e).__name__}"
        ) from None

    return ScanReport(
        inventory=Inventory(generated_at=datetime.now(UTC)),
        result=RuleResult(findings=findings),
    )
