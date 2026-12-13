"""Delta between two scan reports.

Compare findings across two ScanReports by their stable Finding.id hash. The
previous scan is a JSON report saved from an earlier `apl scan --format json`
run. Zero infrastructure: just a file.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from pydantic import BaseModel, Field

if TYPE_CHECKING:
    from apl.scan import ScanReport


class Delta(BaseModel):
    """Which findings are new, resolved, or unchanged across two scans.

    Values are sorted lists of Finding.id strings.
    """

    new: list[str] = Field(default_factory=list)
    resolved: list[str] = Field(default_factory=list)
    unchanged: list[str] = Field(default_factory=list)

    @property
    def is_empty(self) -> bool:
        return not (self.new or self.resolved)


def compute_delta(current: ScanReport, baseline: ScanReport) -> Delta:
    """Compare current findings against a baseline by Finding.id.

    Matching is exact: two findings match iff their `id` field is equal.
    Finding.id is a stable hash (see models.Finding.id), so if the hash
    algorithm ever changes, every finding in an older baseline will show
    as resolved + the current ones as new. Document that in release notes
    when it happens.
    """
    current_ids = {f.id for f in current.result.findings}
    baseline_ids = {f.id for f in baseline.result.findings}
    return Delta(
        new=sorted(current_ids - baseline_ids),
        resolved=sorted(baseline_ids - current_ids),
        unchanged=sorted(current_ids & baseline_ids),
    )

def exceeds_new_threshold(report, fail_on: str) -> bool:
    """True if any finding in report.delta.new is at or above `fail_on` severity.

    Returns False when:
      - fail_on is 'none'
      - report.delta is None (no baseline was supplied)
      - delta.new is empty
    """
    if fail_on == "none":
        return False
    if report.delta is None:
        return False
    from apl.models import Severity
    from apl.scan import SEVERITY_ORDER

    floor = SEVERITY_ORDER[Severity(fail_on)]
    new_ids = set(report.delta.new)
    return any(
        f.id in new_ids and SEVERITY_ORDER[f.severity] >= floor
        for f in report.result.findings
    )