"""Report renderers. Every renderer's output goes through apl.redact.scrub."""

from __future__ import annotations

from apl import idmask
from apl.agent_redact import anonymise_finding_text
from apl.report.common import anonymised
from apl.report.json_report import render_json
from apl.report.markdown import render_markdown
from apl.report.sarif import render_sarif
from apl.scan import ScanReport

RENDERERS = {"md": render_markdown, "json": render_json, "sarif": render_sarif}


def render(report: ScanReport, fmt: str) -> str:
    original_agent = report.inventory.agent
    new_inv = anonymised(report.inventory)
    update: dict = {"inventory": new_inv}
    if idmask.anonymising_names() and original_agent is not None:
        new_findings = [
            f.model_copy(update={"fix": anonymise_finding_text(f.fix, original_agent)})
            for f in report.result.findings
        ]
        update["result"] = report.result.model_copy(update={"findings": new_findings})
    report = report.model_copy(update=update)
    try:
        return RENDERERS[fmt](report)
    except KeyError:
        raise ValueError(f"unsupported format: {fmt}") from None