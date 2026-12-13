"""Tests for apl.delta.exceeds_new_threshold and the --fail-on-new flag."""

from __future__ import annotations

from datetime import UTC, datetime

from apl.delta import Delta, exceeds_new_threshold
from apl.models import Finding, Inventory, RuleResult, Severity
from apl.scan import ScanReport


def _finding(fid: str, severity: Severity = Severity.MEDIUM) -> Finding:
    return Finding(
        id=fid,
        rule_id=fid.split(":")[0],
        title="test",
        severity=severity,
        status="violation",
        subject="test/subject",
        fix="fix",
        confidence=0.7,
        confidence_reason="r",
    )


def _report(findings: list[Finding], delta: Delta | None = None) -> ScanReport:
    return ScanReport(
        inventory=Inventory(generated_at=datetime(2026, 1, 1, tzinfo=UTC)),
        result=RuleResult(findings=findings),
        delta=delta,
    )


def test_none_threshold_never_fails():
    report = _report(
        [_finding("APL-007:new", Severity.CRITICAL)],
        delta=Delta(new=["APL-007:new"]),
    )
    assert exceeds_new_threshold(report, "none") is False


def test_no_delta_never_fails():
    report = _report([_finding("APL-007:x", Severity.CRITICAL)])
    assert exceeds_new_threshold(report, "medium") is False


def test_empty_new_never_fails():
    report = _report(
        [_finding("APL-007:x", Severity.CRITICAL)],
        delta=Delta(new=[], resolved=[], unchanged=["APL-007:x"]),
    )
    assert exceeds_new_threshold(report, "medium") is False


def test_new_finding_at_threshold_fails():
    report = _report(
        [_finding("APL-007:x", Severity.MEDIUM)],
        delta=Delta(new=["APL-007:x"]),
    )
    assert exceeds_new_threshold(report, "medium") is True


def test_new_finding_above_threshold_fails():
    report = _report(
        [_finding("APL-007:x", Severity.HIGH)],
        delta=Delta(new=["APL-007:x"]),
    )
    assert exceeds_new_threshold(report, "medium") is True


def test_new_finding_below_threshold_does_not_fail():
    report = _report(
        [_finding("APL-007:x", Severity.LOW)],
        delta=Delta(new=["APL-007:x"]),
    )
    assert exceeds_new_threshold(report, "medium") is False


def test_only_old_findings_above_threshold_does_not_fail():
    report = _report(
        [_finding("APL-007:old", Severity.HIGH), _finding("APL-007:new", Severity.LOW)],
        delta=Delta(new=["APL-007:new"], unchanged=["APL-007:old"]),
    )
    assert exceeds_new_threshold(report, "medium") is False


def test_mixed_new_findings():
    report = _report(
        [
            _finding("APL-007:a", Severity.LOW),
            _finding("APL-007:b", Severity.MEDIUM),
            _finding("APL-007:c", Severity.HIGH),
        ],
        delta=Delta(new=["APL-007:a", "APL-007:b", "APL-007:c"]),
    )
    assert exceeds_new_threshold(report, "high") is True
    assert exceeds_new_threshold(report, "medium") is True
    assert exceeds_new_threshold(report, "low") is True