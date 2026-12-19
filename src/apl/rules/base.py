"""Shared helpers for rules. Every finding is built here so every string goes through redact."""

from __future__ import annotations

import hashlib

from apl import idmask
from apl.models import (
    AppRef,
    Capability,
    CredentialKind,
    EntraApp,
    Evidence,
    Finding,
    Inventory,
    MappingRef,
    MCPServer,
    RuleSkip,
    Severity,
    Tool,
)
from apl.redact import redact, remove_secrets

MAX_SUBJECT = 200  # subjects can embed tool names, which are untrusted server output

# Suggested mappings. Only IDs looked up on owasp.org (see docs/ASSUMPTIONS.md, R1).
LLM06 = MappingRef(
    framework="OWASP Top 10 for LLM Applications 2025",
    id="LLM06:2025",
    title="Excessive Agency",
    url="https://genai.owasp.org/llmrisk/llm062025-excessive-agency/",
)
ASI03 = MappingRef(
    framework="OWASP Top 10 for Agentic Applications 2026",
    id="ASI03",
    title="Identity & Privilege Abuse",
    url=(
        "https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-"
        "the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/"
    ),
)
NHI1 = MappingRef(
    framework="OWASP Non-Human Identities Top 10 2025",
    id="NHI1:2025",
    title="Improper Offboarding",
    url="https://owasp.org/www-project-non-human-identities-top-10/2025/1-improper-offboarding/",
)
NHI7 = MappingRef(
    framework="OWASP Non-Human Identities Top 10 2025",
    id="NHI7:2025",
    title="Long-Lived Secrets",
    url="https://owasp.org/www-project-non-human-identities-top-10/2025/7-long-lived-secrets/",
)
NHI5 = MappingRef(
    framework="OWASP Non-Human Identities Top 10 2025",
    id="NHI5:2025",
    title="Overprivileged NHI",
    url="https://owasp.org/www-project-non-human-identities-top-10/2025/5-overprivileged-nhi/",
)

# Tools at or below this classifier confidence cannot support a hard verdict.
LOW_CONFIDENCE = 0.5
ENTRA_ORIGIN = {"live": "graph.microsoft.com/v1.0", "mock": "entra-mock"}
_ENTRA_KINDS = {
    CredentialKind.OAUTH_APP,
    CredentialKind.SERVICE_PRINCIPAL,
    CredentialKind.MANAGED_IDENTITY,
}


def is_uncertain(tool: Tool) -> bool:
    """Unclassified or low-confidence: a rule may ask for review but must not convict."""
    return (
        Capability.UNKNOWN in tool.capabilities
        or tool.classification_confidence <= LOW_CONFIDENCE
    )


def kind_confidence(kind_source: str) -> tuple[float, str]:
    """Confidence penalty for how the credential kind was established (ASSUMPTION A8)."""
    if kind_source == "verified":
        return 1.0, "credential kind verified"
    if kind_source == "inferred":
        return 0.75, "credential kind inferred from env var/header name"
    return 0.6, "credential kind unknown"


def app_label(app: EntraApp | AppRef) -> str:
    """Display names are tenant-controlled and not unique, so the app id stays in the subject."""
    masked = f"({idmask.show('app', app.app_id)})"
    if not app.display_name:
        return masked
    name = remove_secrets(app.display_name)
    idmask.register_name("app-name", name[:60], full=name)  # the cut form must match too
    return f"{name[:60]} {masked}"


def app_subject(server: str, app: EntraApp | AppRef, detail: str = "") -> str:
    """The one subject format for anything about a linked app (ASSUMPTIONS R18)."""
    subject = f"{server} / {app_label(app)}"
    return f"{subject} / {detail}" if detail else subject


def app_ref(app: EntraApp) -> AppRef:
    return AppRef(app_id=app.app_id, display_name=app.display_name)


def entra_targets(
    inv: Inventory, srv: MCPServer, rule_id: str, missing: str
) -> tuple[list[EntraApp], list[RuleSkip]]:
    """Apps to evaluate on this server, and a skip for each one that should be there but is not.

    A server with no Entra link and no Entra-kind credential is out of scope: no skip (R12).
    """
    purposes = inv.agent.servers if inv.agent else []
    ids = {c.entra_app_id.lower() for c in srv.credentials if c.entra_app_id}
    ids |= {p.entra_app_id.lower() for p in purposes if p.server == srv.name and p.entra_app_id}
    absent = ids - {a.app_id.lower() for a in srv.entra_apps}
    skips = []
    if not ids and any(c.kind in _ENTRA_KINDS for c in srv.credentials):
        skips.append(skip(rule_id, srv.name, f"{missing} (no Entra app id for this server)"))
    elif absent and inv.entra_source is None:
        skips.append(skip(rule_id, srv.name, f"{missing} (run with --entra or --entra-mock)"))
    else:
        skips += [
            skip(
                rule_id,
                f"{srv.name} / ({idmask.show('app', i)})",
                f"{missing} (app not found in Entra)",
            )
            for i in sorted(absent)
        ]
    return srv.entra_apps, skips


def _r(s: str) -> str:
    """Names go first: later steps cut and change the text, and then a name would not match."""
    return redact(idmask.mask_names(s))


def _ev(e: Evidence) -> Evidence:
    return Evidence(
        source=_r(e.source),
        pointer=_r(e.pointer) if e.pointer else None,
        note=_r(e.note) if e.note else None,
    )


def make_finding(
    rule_id: str,
    title: str,
    severity: Severity,
    subject: str,
    *,
    fix: str,
    confidence: float,
    confidence_reason: str,
    granted: list[str] | None = None,
    required: list[str] | None = None,
    evidence: list[Evidence] | None = None,
    mappings: list[MappingRef] | None = None,
    status: str = "violation",
) -> Finding:
    linked = next((e.app for e in evidence or [] if e.app), None)
    if linked:  # rules give "server/detail"; the evidence says which app that is
        server, _, detail = subject.partition("/")
        subject = app_subject(server, linked, detail.replace("/", " / "))
    subj = _r(subject)[:MAX_SUBJECT]
    # The same in every mode, so neither --show-ids nor --anonymise-names changes an id (R19).
    identity = f"{rule_id}|{idmask.pseudonymise(remove_secrets(subject))[:MAX_SUBJECT]}"
    if linked:  # two apps can sit behind one server and variable name (ASSUMPTIONS R17)
        identity += f"|{idmask.digest(linked.app_id)}"
    digest = hashlib.sha256(identity.encode()).hexdigest()[:12]
    return Finding(
        id=f"{rule_id}:{digest}",
        rule_id=rule_id,
        title=_r(title),
        severity=severity,
        status=status,
        subject=subj,
        granted=[_r(g) for g in granted or []],
        required=[_r(x) for x in required or []],
        evidence=[_ev(e) for e in evidence or []],
        fix=_r(fix),
        confidence=round(max(0.0, min(1.0, confidence)), 2),
        confidence_reason=_r(confidence_reason),
        suggested_mappings=list(mappings or []),
        entra_app_ids=sorted({e.app.app_id for e in evidence or [] if e.app}),
    )


def skip(rule_id: str, subject: str, missing: str) -> RuleSkip:
    return RuleSkip(
        rule_id=rule_id,
        subject=_r(subject)[:MAX_SUBJECT],
        reason=f"not evaluated: missing {_r(missing)}",
    )
