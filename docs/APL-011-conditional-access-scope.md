# APL-011 — Conditional Access gaps for agents

Status: Scope — v0.4.0 track (revised 2026-12-17, see the Revision section)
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
   (directly or via `servicePrincipalFilter`).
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
      "servicePrincipalFilter": { "rule": "…" },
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
- **Filter rules** (`servicePrincipalFilter`) — MVP treats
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
  `servicePrincipalFilter`.

## Status 2026-12-18: what was built

Built for v0.4.0 (unreleased): the data layer (#32) and the rule `apl011_no_conditional_access`,
checked against Microsoft's documentation the same day.

Matches the plan:
- A linked app is covered when an enabled policy lists its service principal in
  `includeServicePrincipals` (or `ServicePrincipalsInMyTenant`) and does not exclude it.
- The rule still fires without the Workload Identities Premium licence. Severity is low and the fix
  text names the licence. Licence detection is still out of scope.
- A policy that selects service principals by `servicePrincipalFilter` is not evaluated. An enforced
  one turns the finding into `review_required` (confidence 0.5) instead of clearing the app.
- Disabled policies are ignored.

Differs from the plan:
- Report-only policies are treated as not covering, with the same finding as no policy. There is no
  separate report-only variant yet.
- There is no tenant-level summary finding when the tenant has no policies. Each linked app gets its
  own finding.
- Only single-tenant application service principals are evaluated. Managed identities, multi-tenant
  apps and agent identities are skipped with a reason. Agent identities stay a follow-up (see the
  2026-12-17 revision below).
- Unreadable or unparseable policy data is a skip, never a finding. The collector needs the optional
  `Policy.Read.All` permission.

Not built yet:
- `agent.yaml` exclusions for break-glass service principals. `AgentSpec` has no `exclusions` field
  today, so the "existing mechanism APL-010 uses" mentioned in the edge cases does not exist and
  needs designing.
- Everything under "Out of scope for v0.4.0".

Decisions and sources are in `docs/ASSUMPTIONS.md` (G2 and R23).

## Revision 2026-12-17: Conditional Access now targets agents directly

Microsoft's Conditional Access for agents pages (copies read 2026-11-28 to 2026-11-30, plus search snippets on 2026-12-17) change one assumption in this note. Wording differs between locale copies and some labels say preview, so re-check the live pages before relying on any detail.

### What changed
- Conditional Access has a separate assignment for agents: all agent identities, selected agent identities (including by custom security attributes), agent identity blueprints (which also cover identities created later) and agent user accounts.
- This note assumes agents, including Entra Agent ID agents, are covered by workload-identity policies through `conditions.clientApplications`. One copy of Microsoft's page lists, among the cases where Conditional Access does not apply, a policy scoped to users or workload identities rather than to agents. If that holds, the checks above could treat an agent identity as covered when it is not, which hides a real gap.
- Agent identities support one condition (agent risk, preview) and one control (block). Agent user accounts support more conditions, and block or require a compliant device. Agent policies apply when the agent uses its own identity, not when it acts for a signed-in user.
- Policies do not apply when an agent authenticates with an API key, when security defaults are on, when a blueprint gets a Graph token to create identities, or at the intermediate token exchange step.
- Licensing differs between page copies: Microsoft 365 E7, or Agent 365 plus Entra P1 or Microsoft 365 E3 in one; P1 or P2 with Agent 365 "soon" required in another. Check the live page.

### Effect on this scope
- The MVP stays limited to plain service principals and app registrations through `clientApplications`, which is what apl inventories today.
- For Entra Agent ID agents, do not report "covered" or "not covered" from workload-identity policies until that is verified. In the MVP, skip them with a note ("agent identity: Conditional Access for agents not evaluated") instead of raising a finding.
- Candidate follow-up checks, once the Graph shape is confirmed: (a) agent identities exist but no policy targets agents (all, blueprint or attribute); (b) no policy uses the agent risk condition to block; (c) a policy covers an agent identity but not its agent user account.

### Open questions
- Which Graph property marks agent targeting in a conditional access policy? Microsoft's how-to page describes only the portal. Check the beta `conditionalAccessPolicy` resource, or export a policy from a test tenant. The permission is likely `Policy.Read.All`; confirm.
- Does a workload-identity policy that includes all service principals apply to agent identities? Test in a tenant if possible, otherwise treat as unknown.
- Whether the agent Conditional Access licence can be detected through `/subscribedSkus` stays a later item.

## Timeline

- Scope doc merged: 2026-12-17 (the 2026-12-15 branch was never merged)
- Implementation + tests: by 2026-12-22
- Docs + CHANGELOG: 2026-12-23
- Release v0.4.0: 2026-12-25 (or first week of Jan)