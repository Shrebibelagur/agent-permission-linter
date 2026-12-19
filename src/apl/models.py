"""Core data models. Everything downstream (rules, reasoning, reporters) consumes these."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class Capability(StrEnum):
    READ = "read"
    WRITE = "write"
    DELETE = "delete"
    EXECUTE = "execute"
    NETWORK = "network"
    UNKNOWN = "unknown"  # name gave no recognised verb; needs human review


# Ordinal used for "granted exceeds required" comparisons. UNKNOWN ranks highest: until someone
# reviews it, an unclassified tool cannot be shown to be less powerful than execute.
CAPABILITY_RISK: dict[Capability, int] = {
    Capability.READ: 1,
    Capability.NETWORK: 2,
    Capability.WRITE: 3,
    Capability.DELETE: 4,
    Capability.EXECUTE: 5,
    Capability.UNKNOWN: 6,
}


class Transport(StrEnum):
    STDIO = "stdio"
    HTTP = "http"  # Streamable HTTP
    SSE = "sse"  # legacy HTTP+SSE (deprecated in MCP 2026-07-28)
    UNKNOWN = "unknown"


class CredentialKind(StrEnum):
    OAUTH_APP = "oauth_app"
    SERVICE_PRINCIPAL = "service_principal"
    MANAGED_IDENTITY = "managed_identity"
    API_KEY = "api_key"
    PAT = "personal_access_token"  # maker-mode: a human's own token
    USER_DELEGATED = "user_delegated"
    NONE = "none"
    UNKNOWN = "unknown"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AppRef(BaseModel):
    """The Entra app a fact is about. Finding input only: the full id is never printed."""

    app_id: str
    display_name: str = ""


class Evidence(BaseModel):
    """Where a fact came from. `source` is a file path or API endpoint; never a secret."""

    source: str
    pointer: str | None = None  # JSON pointer / key path
    note: str | None = None
    app: AppRef | None = Field(default=None, exclude=True)


class CredentialRef(BaseModel):
    """A reference to a credential. Holds the env var NAME, never the value."""

    model_config = ConfigDict(frozen=True)

    kind: CredentialKind = CredentialKind.UNKNOWN
    # ASSUMPTION A8: "inferred" = guessed from an env var/header name; "verified" = confirmed from
    # Entra (G10). "unknown" = no basis for a kind at all.
    kind_source: Literal["inferred", "verified", "unknown"] = "unknown"
    env_var: str | None = None
    header: str | None = None
    inline_secret_detected: bool = False  # a literal secret was in the config (value discarded)
    entra_app_id: str | None = None  # linked later by collector / agent.yaml
    # Scopes/permissions actually granted (Graph permissions, OAuth or PAT scopes). Static configs
    # never contain these; the Entra collector fills them. None = not known.
    granted_scopes: list[str] | None = None
    evidence: Evidence | None = None


class ToolAnnotations(BaseModel):
    """MCP tool annotations. Per spec these are HINTS from an untrusted server."""

    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    read_only_hint: bool | None = Field(default=None, alias="readOnlyHint")
    destructive_hint: bool | None = Field(default=None, alias="destructiveHint")
    idempotent_hint: bool | None = Field(default=None, alias="idempotentHint")
    open_world_hint: bool | None = Field(default=None, alias="openWorldHint")


class Tool(BaseModel):
    name: str
    description: str | None = None  # UNTRUSTED - wrap before any LLM use
    annotations: ToolAnnotations | None = None
    # From inputSchema: property names only (ASSUMPTION C2). UNTRUSTED; the schema is not kept.
    parameters: list[str] = Field(default_factory=list)
    schema_injection_suspected: bool = False
    capabilities: set[Capability] = Field(default_factory=set)
    classification_reasons: list[str] = Field(default_factory=list)
    classification_confidence: float = 0.0
    classification_flags: list[str] = Field(default_factory=list)  # e.g. review required
    # ASSUMPTION S4: spec defaults for hints the server omitted. Reported only, never used to
    # classify (applying destructiveHint=true by default would mark every tool as delete).
    annotation_defaults_unapplied: dict[str, bool] = Field(default_factory=dict)
    annotation_flags: list[str] = Field(default_factory=list)


class CredentialExpiry(BaseModel):
    """Expiry metadata only. `secretText`, `hint` and `key` are deliberately not copied."""

    kind: Literal["password", "key"]
    key_id: str | None = None
    start_date_time: datetime | None = None
    end_date_time: datetime | None = None  # None with end_unreadable False = no expiry set
    end_unreadable: bool = False  # Graph sent something that is not a date
    pointer: str | None = None


class SignInActivity(BaseModel):
    """Last sign-in times Graph reported for one service principal. EVIDENCE only, never a verdict.

    Microsoft does not document how far back this data goes (ASSUMPTIONS G8), so an empty value
    means "no sign-in found in data of unknown range", never "unused" or "safe to delete".
    """

    record_found: bool = True  # False: Graph answered but had no record for this app
    last_any: datetime | None = None
    delegated_client: datetime | None = None
    delegated_resource: datetime | None = None
    app_client: datetime | None = None
    app_resource: datetime | None = None


class EntraApp(BaseModel):
    """One app as linked to a scan. Keyed by appId (client id), never by object id."""

    app_id: str
    display_name: str = ""
    application_object_id: str | None = None  # None: registered in another tenant
    service_principal_id: str | None = None  # None: no enterprise app, so nothing is granted
    service_principal_type: str | None = None
    credentials: list[CredentialExpiry] = Field(default_factory=list)
    credentials_gap: str | None = None  # why `credentials` may be incomplete; None = complete
    # ids only: names and UPNs are personal data. None = not collected; [] = Graph says no owners.
    owner_ids: list[str] | None = None
    delegated_all_principals: list[str] = Field(default_factory=list)  # admin consent, all users
    delegated_per_user: list[str] = Field(default_factory=list)  # consent for specific users
    application_permissions: list[str] = Field(default_factory=list)
    # Evidence only, never a verdict. None = not read; `sign_in_gap` says why.
    sign_in: SignInActivity | None = None
    sign_in_gap: str | None = None

    def granted_scopes(self) -> list[str]:
        return sorted(
            {
                *self.delegated_all_principals,
                *self.delegated_per_user,
                *self.application_permissions,
            }
        )


class MCPServer(BaseModel):
    name: str
    transport: Transport = Transport.UNKNOWN
    command: str | None = None
    args: list[str] = Field(default_factory=list)  # redacted
    url: str | None = None  # redacted (query strings stripped)
    env_keys: list[str] = Field(default_factory=list)  # names only, values dropped
    credentials: list[CredentialRef] = Field(default_factory=list)
    tools: list[Tool] = Field(default_factory=list)
    tools_source: str = "none"  # none | fixture | live
    # Entra apps linked to this server. Rule input only; never dumped (owner ids, key ids).
    entra_apps: list[EntraApp] = Field(default_factory=list, exclude=True)
    # Tool names the client runs WITHOUT asking the user (Cline `autoApprove`, Roo `alwaysAllow`).
    # None = the config says nothing; [] = nothing auto-approved. ASSUMPTION R7.
    auto_approve: list[str] | None = None
    auto_approve_pointer: str | None = None
    disabled: bool = False
    source_format: str = "unknown"
    # ASSUMPTION A3: "unverified" = we found no current official doc for this config shape.
    format_status: Literal["verified", "unverified"] = "verified"
    evidence: Evidence

    def granted_capabilities(self) -> set[Capability]:
        caps: set[Capability] = set()
        for t in self.tools:
            caps |= t.capabilities
        return caps


class ServerPurpose(BaseModel):
    server: str
    required_capabilities: set[Capability] = Field(default_factory=set)
    # Tool names this server is needed for. Optional; listed tools count as declared purpose.
    required_tools: list[str] | None = None
    justification: str | None = None
    approval_gate: bool = False
    entra_app_id: str | None = None
    required_graph_permissions: list[str] = Field(default_factory=list)


class AgentSpec(BaseModel):
    """User-supplied agent.yaml - the declared task purpose (trusted input)."""

    model_config = ConfigDict(extra="forbid")

    name: str
    purpose: str
    owner: str | None = None
    data_classification: str | None = None
    # Who invokes the agent: "single" (its owner only) or "multiple" (shared by many users).
    # Optional; APL-002 is skipped when absent.
    invokers: Literal["single", "multiple"] | None = None
    # Why a high-risk permission is needed: permission name -> reason. Optional; used by APL-006.
    justifications: dict[str, str] = Field(default_factory=dict)
    # APL-005 credential lifetime limits, in days. Over `max_secret_lifetime_days` is low (default
    # 180); over `long_secret_lifetime_days` is medium (default 365, or the low limit if higher).
    max_secret_lifetime_days: int | None = Field(default=None, ge=1)
    long_secret_lifetime_days: int | None = Field(default=None, ge=1)
    servers: list[ServerPurpose] = Field(default_factory=list)


# Graph conditionalAccessPolicy.state values we care about.
CA_STATE_ENABLED = "enabled"
CA_STATE_REPORT_ONLY = "enabledForReportingButNotEnforced"


class ConditionalAccessClientApplications(BaseModel):
    """Which service principals a CA policy targets (`conditions.clientApplications`)."""

    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    # None = CA policies were not collected; [] = Graph returned none. Rule input only.
    conditional_access_policies: list[ConditionalAccessPolicy] | None = Field(
        default=None, exclude=True
    )

    include_service_principals: list[str] = Field(
        default_factory=list, alias="includeServicePrincipals"
    )
    exclude_service_principals: list[str] = Field(
        default_factory=list, alias="excludeServicePrincipals"
    )
    service_principal_filter: dict[str, Any] | None = Field(
        default=None, alias="servicePrincipalFilter"
    )


class ConditionalAccessConditions(BaseModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    client_applications: ConditionalAccessClientApplications | None = Field(
        default=None, alias="clientApplications"
    )


class ConditionalAccessGrantControls(BaseModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    operator: str | None = None
    built_in_controls: list[str] = Field(default_factory=list, alias="builtInControls")


class ConditionalAccessPolicy(BaseModel):
    """A Conditional Access policy as read from Graph. Parses raw Graph JSON.

    extra="ignore" (not "forbid" like AgentSpec): this is live API data, not user-authored YAML.
    """

    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    id: str
    display_name: str = Field(alias="displayName")
    state: str
    conditions: ConditionalAccessConditions = Field(default_factory=ConditionalAccessConditions)
    grant_controls: ConditionalAccessGrantControls | None = Field(
        default=None, alias="grantControls"
    )

    @property
    def is_enforced(self) -> bool:
        return self.state == CA_STATE_ENABLED
        
    @property
    def has_service_principal_filter(self) -> bool:
        apps = self.conditions.client_applications
        return apps is not None and apps.service_principal_filter is not None


class Inventory(BaseModel):
    """Phase-1 output: everything known about an agent before rules run."""

    agent: AgentSpec | None = None
    servers: list[MCPServer] = Field(default_factory=list)
    generated_at: datetime
    warnings: list[str] = Field(default_factory=list)
    entra_source: Literal["live", "mock"] | None = None  # None = no Entra data in this scan
    # None = CA policies were not collected; [] = Graph returned none. Rule input only.
    conditional_access_policies: list[ConditionalAccessPolicy] | None = Field(
        default=None, exclude=True
    )


class MappingRef(BaseModel):
    """A framework reference. Always a SUGGESTED mapping, never a compliance claim."""

    framework: str
    id: str
    title: str
    url: str
    label: Literal["suggested mapping"] = "suggested mapping"


class Finding(BaseModel):
    """One rule result about one subject. Build via apl.rules.base.make_finding (redacts)."""

    id: str  # stable: "<rule_id>:<hash of subject>"
    rule_id: str
    title: str
    severity: Severity
    # violation = rule says granted exceeds required; review_required = the data cannot support
    # a hard verdict (e.g. unclassified tools) and a human must decide.
    status: Literal["violation", "review_required"] = "violation"
    subject: str
    granted: list[str] = Field(default_factory=list)
    required: list[str] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    fix: str
    confidence: float
    confidence_reason: str
    suggested_mappings: list[MappingRef] = Field(default_factory=list)
    # Linked apps this finding is about. Lets a report attach evidence; never dumped.
    entra_app_ids: list[str] = Field(default_factory=list, exclude=True)


class RuleSkip(BaseModel):
    """A rule that could not be evaluated for a subject. Shown, never silently dropped."""

    rule_id: str
    subject: str
    reason: str  # always starts "not evaluated: missing "


class EvaluatedCheck(BaseModel):
    """A (rule, subject) pair the rule actually evaluated, whether or not it found anything."""

    rule_id: str
    subject: str


class RuleResult(BaseModel):
    findings: list[Finding] = Field(default_factory=list)
    skips: list[RuleSkip] = Field(default_factory=list)
    evaluated: list[EvaluatedCheck] = Field(default_factory=list)

    def ran(self, rule_id: str, subject: str) -> None:
        self.evaluated.append(EvaluatedCheck(rule_id=rule_id, subject=subject))

    def extend(self, other: RuleResult) -> None:
        self.findings.extend(other.findings)
        self.skips.extend(other.skips)
        self.evaluated.extend(other.evaluated)
