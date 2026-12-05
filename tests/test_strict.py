"""Tests for --strict severity escalation."""

from __future__ import annotations

from datetime import UTC, datetime

from apl.models import Finding, Inventory, RuleResult, Severity
from apl.scan import ScanReport, apply_strict


def _finding(
    rule_id: str = "APL-007",
    severity: Severity = Severity.MEDIUM,
    status: str = "violation",
    confidence: float = 0.70,
) -> Finding:
    return Finding(
        id=f"{rule_id}:test",
        rule_id=rule_id,
        title="test finding",
        severity=severity,
        status=status,
        subject="test/subject",
        fix="test fix",
        confidence=confidence,
        confidence_reason="test",
    )


def _report(findings: list[Finding]) -> ScanReport:
    return ScanReport(
        inventory=Inventory(generated_at=datetime(2026, 1, 1, tzinfo=UTC)),
        result=RuleResult(findings=findings),
    )


def test_bumps_medium_violation_to_high():
    report = _report([_finding("APL-007", Severity.MEDIUM)])
    result = apply_strict(report)
    assert result.result.findings[0].severity == Severity.HIGH


def test_does_not_downgrade_when_already_high():
    report = _report([_finding("APL-007", Severity.HIGH)])
    result = apply_strict(report)
    assert result.result.findings[0].severity == Severity.HIGH


def test_promotes_high_confidence_review_required_to_low_violation():
    f = _finding(
        rule_id="APL-999",
        severity=Severity.INFO,
        status="review_required",
        confidence=0.85,
    )
    report = _report([f])
    result = apply_strict(report)
    assert result.result.findings[0].status == "violation"
    assert result.result.findings[0].severity == Severity.LOW


def test_leaves_low_confidence_review_required_alone():
    f = _finding(
        rule_id="APL-007",
        severity=Severity.LOW,
        status="review_required",
        confidence=0.50,
    )
    report = _report([f])
    result = apply_strict(report)
    assert result.result.findings[0].status == "review_required"


def test_untracked_rule_violation_unchanged():
    f = _finding(rule_id="APL-999", severity=Severity.MEDIUM, status="violation")
    report = _report([f])
    result = apply_strict(report)
    assert result.result.findings[0].severity == Severity.MEDIUM