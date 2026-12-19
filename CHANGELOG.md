# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Added
- Findings about a linked Entra app now show when that app last signed in, or "no data" and
  why. It is evidence only: no rule uses it, and it never changes a severity, status or
  confidence. It never says an app is unused or safe to delete. Microsoft does not document how
  far back the data goes, so the report says so. Reports also carry a note to disable an app,
  wait a full business cycle, then delete; apl itself never deletes anything.
- It reads the beta `servicePrincipalSignInActivities` report, one call per linked app, and
  needs the optional `AuditLog.Read.All` permission. Without it, or if Graph answers with an
  error, the evidence says "no data" and the scan carries on. Not yet tested against a real
  tenant.

## 0.4.0 - 2026-12-18

### Changed
- The `--entra-mock` demo tenant now includes Conditional Access policies, so APL-011 shows real results there instead of "not evaluated".
- Markdown reports no longer print an empty "Granted:" for findings with no granted scopes; they print "Required:" alone.

### Added
- APL-011 (new rule): a linked Entra app's service principal has no enforced Conditional Access policy targeting it. Severity is low, because Conditional Access for workload identities needs a Workload Identities Premium licence. Report-only and disabled policies do not count, and a policy that includes `ServicePrincipalsInMyTenant` does. Multi-tenant apps, managed identities and agent identities are skipped, because this kind of policy does not cover them. If an enforced policy selects service principals by filter, the finding is `review_required`, because the filter is not evaluated. If the policies cannot be read, the check is skipped and never reported as a finding.
- With `--entra`, the collector now also reads `/identity/conditionalAccess/policies`: one extra Graph call, needing the `Policy.Read.All` application permission. Without it, APL-011 is skipped for each app and the other rules are unaffected. This read has only been run against mock data so far, not a live tenant. With `--entra-mock`, add `identity.conditionalAccess.policies.json` to the mock folder to exercise the rule.

### Developer
- `src/apl/rules/apl011_no_conditional_access.py` (new): APL-011 rule module.
- `ConditionalAccessPolicy` models in `src/apl/models.py`, and `Inventory.conditional_access_policies` (None = not collected, empty list = Graph returned no policies).
- 1064 tests, 1 skipped.

## 0.3.1 - 2026-12-17

### Changed
- APL-005 (secret hygiene): a credential lifetime over 365 days is now medium. A lifetime over 180 days stays low, and no-expiry and expired credentials stay medium. A multi-year secret no longer rates the same as one just over the 180-day limit.
- APL-005 now raises each finding one level, up to high, when the linked Entra app has no owner (APL-004's condition). Apps whose owners could not be collected are not treated as ownerless.

### Added
- `agent.yaml` accepts `max_secret_lifetime_days` (default 180) and `long_secret_lifetime_days` (default 365) to set the APL-005 credential lifetime limits. Over the first is low and over the second is medium. Both must be at least 1. If you raise the first above 365 without setting the second, the long limit moves up with it.

### Developer
- 1043 tests, 1 skipped.

## 0.3.0 - 2026-12-14

### Added
- Delta reports (`--compare-against <previous.json>`): compare the current scan against a prior JSON report and emit a `new` / `resolved` / `unchanged` breakdown. Markdown and JSON renderers. See `docs/delta.md`.
- `--fail-on-new <severity>`: in CI, fail the build only when a *new* finding is at or above `<severity>`, as judged against `--compare-against`. Pre-existing findings don't block the build. Requires `--compare-against`.
- APL-013 (new rule): admin-consented write-level Microsoft Graph permissions need periodic review. Flags `delegated_all_principals` entries matching write-level prefixes across Mail, Files, Directory, Group, User, Calendars, Sites, Contacts, ChannelMessage, Chat, TeamMember namespaces, and tenant-governance namespaces (Application, AppRoleAssignment, RoleManagement, DelegatedPermissionGrant, OAuth2PermissionGrant, Policy, Domain). Severity medium.
- `docs/competitor-teardown.md` 2026-12-12 update: OSS and commercial landscape shift (mcp-permission-audit/mcp-audits, mcp-triage, Microsoft Entra Dynamic permissions, Okta XAA, NHI market consolidation, WAG spec).
- PyPI Trusted Publishing on the release workflow — no stored API token.

### Developer
- `src/apl/delta.py` (new): `Delta` model, `compute_delta()`, `exceeds_new_threshold()`.
- `src/apl/rules/apl013_unreviewed_admin_consent.py` (new): APL-013 rule module.
- `docs/APL-delta-scope.md` (new): delta reports design doc.
- 1033 tests, 1 skipped.

### Changed
- Narrowed the free-text warning in reports: only `data_classification` is still unmasked under `--anonymise-names`.

### Developer
- New release workflow (`.github/workflows/release.yml`) runs on `v*` tags: builds, SBOM, Sigstore, release assets.
- Added `cyclonedx-bom` to dev dependencies.

## 0.1.0 - 2026-11-13

First release. Read-only: no `apply` command, no writes to Entra, no connection to MCP servers.

### Added

- `apl scan`: reads MCP client configs (Claude Desktop, Claude Code, VS Code, Cursor, Windsurf
  shapes; JSONC accepted), an optional `agent.yaml` with the declared purpose, and saved
  `tools/list` results, offline. Reports in Markdown, JSON (`schema_version` 1.0) and SARIF 2.1.0,
  with `--out` and `--fail-on` for CI. Exit codes: 0 ok, 1 findings at or above `--fail-on`,
  2 error.
- `apl inventory`: the parsed, redacted inventory as JSON.
- Rules:
  - APL-001 over-scoped permission (granted scope adds capabilities no tool on the server needs)
  - APL-002 maker-mode or shared credential
  - APL-004 Entra app with no owner
  - APL-005 secret hygiene on linked Entra credentials (no expiry, expired, lifetime over 180 days)
  - APL-006 high-risk permission with no justification
  - APL-007 tool capability exceeds declared purpose
  - APL-010 no human approval gate on high-impact tools
- A rule that lacks its input reports "not evaluated", and reports never claim "no findings" when
  nothing ran.
- Tool classifier from tool names, MCP annotations and `inputSchema` parameter names. Descriptions
  are never used. Unknown verbs are "unclassified: review required", not guessed.
- Entra collector: `--entra-mock DIR` over saved Graph responses, and `--entra` live, GET only,
  with an OAuth2 client-credentials token over REST. Needs `Application.Read.All` and
  `Directory.Read.All`.
- Output safety: secrets as `[REDACTED]`, salted identifier pseudonyms (`APL_ID_SALT`), URLs as
  `scheme://host/[path-redacted]`, random-looking tokens in `command` and `args` redacted, every
  output, log and crash message scrubbed.
- Debug flags `--show-ids` and `--show-urls`, which warn on stderr and mark the report itself.
- `--anonymise-names` for display, server, agent and owner names.
- Guard harness (`tools/mutation/`): 94 output guards, each broken on purpose and caught by a test.
- Release check (`tools/release_check.py`).
- README: `tools/list` multi-server format, early-release status line, privacy summary, and link to `docs/competitor-teardown.md`.
- Mutation harness: skip `tests/test_gitleaks_config.py` and `tests/test_release_check.py` (both read the real repo and fail inside the throwaway copy by design).
- `LICENSE` (Apache-2.0), `SECURITY.md`, `CONTRIBUTING.md`, `docs/THREAT_MODEL.md`,
  `docs/ASSUMPTIONS.md`.

### Known limits

- Live `--entra` mode has been tested only against Graph-shaped fixtures, not a real tenant.
- No held-out corpus in this repo still measures classifier accuracy: all have been used for
  development (ASSUMPTIONS E7).
- Tool names are server-chosen, so renaming a tool can soften a verdict. See
  [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
