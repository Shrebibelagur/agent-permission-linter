"""Tests for apl.delta.compute_delta."""

from __future__ import annotations

from datetime import UTC, datetime

from apl.delta import Delta, compute_delta
from apl.models import Finding, Inventory, RuleResult, Severity
from apl.scan import ScanReport


def _finding(fid: str = "APL-007:abc", rule_id: str = "APL-007") -> Finding:
    return Finding(
        id=fid,
        rule_id=rule_id,
        title="test",
        severity=Severity.MEDIUM,
        status="violation",
        subject="test/subject",
        fix="fix",
        confidence=0.7,
        confidence_reason="r",
    )


def _report(findings: list[Finding]) -> ScanReport:
    return ScanReport(
        inventory=Inventory(generated_at=datetime(2026, 1, 1, tzinfo=UTC)),
        result=RuleResult(findings=findings),
    )


def test_no_change():
    f = _finding("APL-007:abc")
    d = compute_delta(_report([f]), _report([f]))
    assert d.new == []
    assert d.resolved == []
    assert d.unchanged == ["APL-007:abc"]
    assert d.is_empty


def test_all_new():
    d = compute_delta(_report([_finding("APL-007:abc")]), _report([]))
    assert d.new == ["APL-007:abc"]
    assert d.resolved == []
    assert d.unchanged == []


def test_all_resolved():
    d = compute_delta(_report([]), _report([_finding("APL-007:abc")]))
    assert d.new == []
    assert d.resolved == ["APL-007:abc"]
    assert d.unchanged == []


def test_mixed():
    baseline = _report(
        [_finding("APL-007:abc"), _finding("APL-002:xyz", rule_id="APL-002")]
    )
    current = _report(
        [_finding("APL-007:abc"), _finding("APL-005:new", rule_id="APL-005")]
    )
    d = compute_delta(current, baseline)
    assert d.new == ["APL-005:new"]
    assert d.resolved == ["APL-002:xyz"]
    assert d.unchanged == ["APL-007:abc"]
    assert not d.is_empty


def test_results_are_sorted():
    baseline = _report([])
    current = _report(
        [_finding("APL-007:zzz"), _finding("APL-002:aaa"), _finding("APL-005:mmm")]
    )
    d = compute_delta(current, baseline)
    assert d.new == ["APL-002:aaa", "APL-005:mmm", "APL-007:zzz"]


def test_delta_model_defaults():
    d = Delta()
    assert d.new == [] and d.resolved == [] and d.unchanged == []
    assert d.is_empty


def test_empty_baseline_and_current():
    d = compute_delta(_report([]), _report([]))
    assert d.is_empty