# APL-012 — Blueprint-inherited permissions

Status: Scope — v0.4.0 track
Owner: Shreyas Amaranath
Date: 2026-12-15

## Context

Microsoft's Entra Agent ID platform models an agent in three
layers:

1. **Blueprint** — a template that defines an agent's role,
   identity-provisioning rules, and the base permissions every
   agent instantiated from it receives.
2. **Agent identity** — a service principal instantiated from a
   blueprint. Inherits the blueprint's permissions; may also hold
   direct grants assigned after instantiation.
3. **Agent user** — the user-visible agent surface (optional).

The current apl inventory reads **direct permissions** on each
service principal. It does not resolve blueprint-inherited
permissions. For every agent instantiated from a blueprint, the
audit therefore understates the effective permission set.

With Microsoft's 11-vendor Entra Agent ID rollout completing this
month (Salesforce Agentforce, Amazon AgentCore, Google Vertex AI,
Databricks, Snowflake, Anthropic Claude Managed Agents, OpenAI,
Oracle, SAP, ServiceNow, UiPath), the count of blueprint-based
agents in enterprise tenants is about to grow sharply. Closing the
inheritance gap is now v0.4.0 material.

## What APL-012 detects

Two parts, shipped together:

### Part A — Inventory change (no new rule)

During inventory build, resolve each agent identity's
blueprint-inherited permissions and merge them into the agent's
effective permission set. **Existing rules (APL-004, APL-005,
APL-006, APL-013) then fire on the composite permission set
without code changes.** Each finding's evidence records which
permissions were direct vs inherited, so the fix text can point to
the right place to revoke.

### Part B — APL-012 rule

New rule that makes inheritance itself visible as a finding, for
cases where no individual agent triggers an existing rule but the
blueprint creates aggregate risk.

Fires when:

- A blueprint confers a high-impact scope (reuse APL-013's
  `_HIGH_IMPACT_PREFIXES` list), AND
- The blueprint is instantiated by at least one active agent
  identity.

Finding subject is the **blueprint**, not the agent. Evidence lists
the agent identities currently instantiated from it, so the
operator can see the blast radius before revoking.

## Data source

Microsoft Graph (beta endpoints — pin the API version in the
client, flag as preview in docs):

- `GET /identityGovernance/agentBlueprints` — list blueprints.
- `GET /identityGovernance/agentBlueprints/{id}/permissionGrants`
  — permissions a blueprint grants on instantiation.
- `GET /identityGovernance/agentIdentities?$expand=blueprint`
  — agent identities with their source blueprint reference.

Required scopes:

- `AgentIdentity.Read.All` (delegated or application).
- `Application.Read.All` for the permission grants.

Endpoints are **preview** at time of scoping. Pin to
`beta` in the Graph client and emit a warning in `--verbose` mode
when the response shape differs from the expected schema (fail
closed: skip blueprint resolution, do not silently continue with
direct-only permissions).

## Rule output

- **Rule id:** APL-012
- **Rule name:** `blueprint_high_impact_inheritance`
- **Subject:** the blueprint (new subject type —
  `BlueprintSubject` in subject_formatter.py; add APL-012 to
  `LINKED_RULES` in `tests/test_subject_format.py`).
- **Severity:**
  - `high` if the blueprint grants any scope in APL-013's write
    list AND has ≥ 5 active agent instantiations.
  - `medium` if same scope but < 5 instantiations.
  - `low` if the blueprint has permissions but zero active agents
    (dormant blueprint — still worth flagging).
- **Fix text:** "Review blueprint `<name>` and remove unused
  high-impact permissions, then re-instantiate affected agents. N
  agents currently inherit from this blueprint: [list]. Revoking
  at the blueprint is a single action; revoking per-agent requires
  N operations."

## Edge cases

- **Blueprint with no instantiations** — still flagged (low), since
  a dormant high-impact blueprint is a staged-risk artefact.
- **Agent with both inherited and directly-assigned high-impact
  scope** — APL-013 fires on the composite (Part A); APL-012 also
  fires on the blueprint. Both findings are kept; delta tracking
  (v0.3.0) will show if revoking one clears the other.
- **Blueprint behind a filter** — same treatment as APL-011's
  filter rules: emit a note, not a finding, until we evaluate the
  filter.
- **Beta endpoint absent or 404s** — the inventory step logs a
  warning and sets `inventory.blueprint_resolution: unavailable`.
  APL-012 is skipped entirely with a `skipped` note. Existing
  rules fall back to direct-only permissions (today's behaviour).

## Implementation checklist

- [ ] `src/apl/graph/blueprints.py` — fetch blueprints and
      per-blueprint permission grants.
- [ ] `src/apl/inventory.py` — extend `AgentIdentity` with
      `source_blueprint: BlueprintRef | None` and `inherited_scopes:
      list[Scope]`; extend `EntraInventory` with
      `blueprints: list[Blueprint]`.
- [ ] `src/apl/inventory_build.py` — merge inherited into effective
      scopes during build. Tag each Scope with `source: direct |
      inherited` for evidence reporting.
- [ ] `src/apl/rules/apl012_blueprint_high_impact_inheritance.py`
      — the new rule.
- [ ] Register in `src/apl/rules/__init__.py`.
- [ ] `src/apl/report/common.py` — evidence formatter prints
      `[inherited from blueprint <name>]` suffix when the scope
      source is `inherited`.
- [ ] `src/apl/subject_formatter.py` — add `BlueprintSubject`.
- [ ] `tests/rules/test_apl012.py` — covers:
      - Blueprint with high-impact scope + 5 agents → high finding.
      - Blueprint with high-impact scope + 2 agents → medium.
      - Blueprint with high-impact scope + 0 agents → low.
      - Blueprint with only read-level scopes → no finding.
      - Beta endpoint 404 → rule skipped, inventory unaffected.
- [ ] `tests/test_inventory_merge.py` — covers Part A merge.
      Composite permission set used by APL-013 fires on inherited
      write scope.
- [ ] `tests/fixtures/entra/blueprints.json` — synthetic fixture.
- [ ] Update evidence snapshot tests to reflect
      `[inherited from blueprint <name>]` suffix.
- [ ] Update `tests/test_report_json_sarif.py` counts.
- [ ] `docs/rules.md` — add APL-012.
- [ ] `docs/inventory.md` — document the blueprint resolution
      step and the `blueprint_resolution: available | unavailable`
      flag.
- [ ] `CHANGELOG.md` — add to v0.4.0 section. Call out Part A as
      a behavioural change: existing rules now fire on inherited
      scopes, so first scan after upgrade may surface new findings
      on agents that passed before.
- [ ] README: mention blueprint awareness in the feature list.

## MVP cut (what ships in v0.4.0)

- Part A: inheritance resolution during inventory build (merges
  inherited into effective scopes; evidence tags each scope's
  source).
- Part B: APL-012 rule with the three severity tiers.
- `blueprint_resolution: unavailable` fallback when beta endpoints
  are unreachable.
- Exclusions via `agent.yaml` — `exclusions.apl012_blueprints:
  [<blueprint-id>]`.

## Out of scope for v0.4.0

- Filter-rule evaluation on blueprint include/exclude.
- Blueprint diff reports (what changed in a blueprint between two
  scans) — natural v0.5.0 feature using the delta machinery.
- Cross-blueprint overlap detection (two blueprints granting
  overlapping high-impact scopes to the same agent).

## Release coordination

- Part A is a **breaking change in audit coverage** (agents that
  were clean may surface new findings on first scan after upgrade).
  Call it out in CHANGELOG as a MINOR version bump justifier.
- README's "What's new in v0.4.0" leads with blueprint awareness
  + Microsoft Entra Agent ID 11-vendor expansion as the reason.
- LinkedIn release post pairs with the positioning piece queued
  as NEXT_STEPS item 27.

## Timeline

- Scope doc merged: 2026-12-15
- Implementation + tests: 2026-12-26 → 2027-01-02
- Docs + CHANGELOG: 2027-01-03
- Release v0.4.0: 2027-01-05 (or late Dec if ahead)