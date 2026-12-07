# APL-010 scope: agent.yaml redactor extension

## Problem
User-supplied agent.yaml fields are printed verbatim in reports. These can leak customer names, project names, compliance scope, and owner identities.

## Fields in scope
| Field | Where printed | Current behaviour | Proposed under --anonymise-names |
|---|---|---|---|
| AgentSpec.purpose | Fix text, report intro | verbatim | replace with `[purpose-redacted]` |
| AgentSpec.owner | Report metadata | verbatim | replace with `[owner-redacted]` |
| AgentSpec.data_classification | Report metadata | verbatim | preserve (classification label is low-risk) |
| AgentSpec.justifications | Fix text per rule | verbatim | replace values with `[justification-redacted]`; keep keys |
| ServerPurpose.justification | Fix text | verbatim | replace with `[justification-redacted]` |

## Approach
Hook into the same `--anonymise-names` flag already in scan/inventory. Add an `anonymise_agent_spec()` helper in `apl/idmask.py` or a new `apl/agent_redact.py`. Call it at report render time, not parse time, so the Inventory itself stays truthful for rule evaluation.

## Not in scope
- `AgentSpec.name` — already anonymised under --anonymise-names (per the existing help text).
- Automatic always-on redaction. The behaviour stays opt-in via --anonymise-names so maker-mode users can still debug.

## Open questions
- Should `data_classification` redact under --strict-anonymise (a new flag), or stay always visible?
- Should the JSON report expose a `"redacted": true` marker so downstream tools can detect masking?