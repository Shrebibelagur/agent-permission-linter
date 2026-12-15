# APL-011 — Conditional Access gaps for agents

Status: Scope — v0.4.0 track
Owner: Shreyas Amaranath
Date: 2026-12-15

## What it detects

Service principals (including Entra Agent ID agents) that are **not
in scope of any enabled sign-in Conditional Access policy that
targets workload identities**.

A finding is raised when at least one of the following is true for
an agent in the inventory:

1. No enabled CA policy includes the agent's service principal
   object id under `conditions.clientApplications.includeServicePrincipals`
   (directly or via `includeServicePrincipalsFilter`).
2. Every enabled CA policy that would otherwise cover the agent
   excludes it via `excludeServicePrincipals` or
   `excludeServicePrincipalsFilter`.
3. Only Report-only policies cover the agent (no enforcing policy
   is in scope). This is reported as a **lower severity** variant.

## Why it matters

Without a CA policy in scope, an agent sign-in is unrestricted by:

- Workload identity risk (sign-in risk, identity risk)
- Location / geo restrictions
- Device / compliant workload posture
- Named locations and trusted IP ranges
- Session controls (continuous access evaluation)

For agents with admin-consented write scopes (flagged separately by
APL-013), a missing CA policy is an operational gap: a stolen
client secret or a leaked federated credential is usable from
anywhere until the secret is rotated.

## Data source

Microsoft Graph:

- `GET /identity/conditionalAccess/policies` — all CA policies in
  the tenant. Requires delegated
  `Policy.Read.ConditionalAccess` or application
  `Policy.Read.All`.
- Existing inventory already carries each `EntraApp` / `AgentIdentity`
  with its service principal `objectId`.

Policy shape of interest (trimmed):

```json
{
  "id": "…",
  "state": "enabled | enabledForReportingButNotEnforced | disabled",
  "conditions": {
    "clientApplications": {
      "includeServicePrincipals": ["All" | "<spn-object-id>"],
      "excludeServicePrincipals": ["<spn-object-id>"],
      "includeServicePrincipalsFilter": { "rule": "…" },
      "excludeServicePrincipalsFilter": { "rule": "…" }
    }
  }
}
```

## Rule output

- **Rule id:** APL-011
- **Rule name:** `conditional_access_coverage`
- **Subject:** the service principal (same subject formatter as
  APL-004 / APL-013 — add APL-011 to `LINKED_RULES` in
  `tests/test_subject_format.py`).
- **Severity:**
  - `high` when the agent has at least one admin-consented write
    scope (reuse APL-013's `_HIGH_IMPACT_PREFIXES` list).
  - `medium` when the agent has any admin-consented scope but only
    read-level.
  - `low` when only Report-only policies cover the agent (variant 3).
- **Fix text:** "Create or extend a Conditional Access policy that
  targets this service principal under 'Workload identities'
  conditions. Require sign-in risk ≤ low and restrict to approved
  locations."

## License / licensing notes

Workload Identity Premium coverage in CA requires an **Entra
Workload ID Premium** add-on (previously called "Workload
Identities Premium"). The rule still fires without the license; the
fix text mentions the SKU so users know what to buy. Not detecting
license state in MVP — read from `/subscribedSkus` is a V+1 item.

## Edge cases

- **Break-glass service principals** — users will want to exclude
  these. Use the existing `exclusions:` block in `agent.yaml`
  (same mechanism APL-010 uses). Add a named exclusion
  `apl011_ca_coverage_ignore: [<spn-object-id>]`.
- **Filter rules** (`includeServicePrincipalsFilter`) — MVP treats
  a filter as "potentially covers everything"; emit a *note*
  finding rather than clearing the agent. V+1: evaluate the filter
  rule against the agent's attributes.
- **Disabled policies** — skip.
- **No CA policies at all in tenant** — one summary finding with
  `scope: tenant`, rather than N per-agent findings.

## Implementation checklist

- [ ] `src/apl/graph/conditional_access.py` — fetch and parse CA
      policies (reuse existing Graph client).
- [ ] `src/apl/inventory.py` — extend `EntraInventory` with
      `ca_policies: list[CAPolicy]`.
- [ ] `src/apl/rules/apl011_conditional_access_coverage.py` — the
      rule itself.
- [ ] Register in `src/apl/rules/__init__.py`.
- [ ] `tests/rules/test_apl011.py` — covers:
      - No CA policies in tenant → tenant-scope finding.
      - Agent uncovered by all policies → per-agent finding.
      - Agent covered by enabled policy → no finding.
      - Agent covered only by Report-only policy → low-severity finding.
      - Agent in `exclusions.apl011_ca_coverage_ignore` → no finding.
      - Filter rule on policy → note finding.
- [ ] `tests/fixtures/entra/ca_policies.json` — synthetic fixture.
- [ ] Update `tests/test_report_json_sarif.py` counts (notes
      count, evaluated count, skipped count).
- [ ] Update `tests/snapshots/*.md` with `APL_UPDATE_SNAPSHOTS=1`.
- [ ] `docs/rules.md` — add APL-011 to rule table.
- [ ] `CHANGELOG.md` — add to v0.4.0 section.

## MVP cut (what ships in v0.4.0)

- Detect "no enabled enforcing policy covers this agent"
  (variants 1 + 2 above).
- Report-only policy detection (variant 3).
- Exclusions via `agent.yaml`.
- Filter rules emit a `note`, not a finding.

## Out of scope for v0.4.0

- Named-location evaluation (which locations the policy allows).
- Policy strength evaluation (does it actually require MFA, risk
  level, etc.).
- License detection via `/subscribedSkus`.
- Dynamic membership evaluation for
  `includeServicePrincipalsFilter`.

## Timeline

- Scope doc merged: 2026-12-15
- Implementation + tests: by 2026-12-22
- Docs + CHANGELOG: 2026-12-23
- Release v0.4.0: 2026-12-25 (or first week of Jan)