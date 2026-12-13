# Delta reports (`--compare-against`)

`apl scan --compare-against <previous.json>` compares the current scan against a prior JSON report and surfaces which findings are new, resolved, or unchanged.

## When to use it

- **Weekly tenant scans** — see what changed since last week, not everything that's ever been wrong.
- **PR gates** — catch new findings introduced by a change without re-flagging pre-existing debt.
- **Remediation tracking** — count resolved findings over time without a database.

## How matching works

Two findings are considered "the same finding" across two scans if their `Finding.id` fields are equal. `Finding.id` is a stable hash of the rule ID and subject, so a finding stays the same across unrelated changes to severity, confidence or evidence.

Field-level changes (severity bumps, confidence shifts, granted scope drift) are **not** surfaced in the delta today. Those findings appear in `unchanged`. A `--delta-verbose` mode may be added later.

## Baseline file format

The baseline must be a JSON report written by `apl scan --format json --out <path>`. Only the `findings` list is read; everything else in the baseline is ignored.

If `apl` ever changes how `Finding.id` is computed, baselines from older versions will show every current finding as **new** and every baseline finding as **resolved**. When that happens the release notes will flag it and recommend regenerating the baseline.

## Example

```bash
# Week 1: capture the baseline
apl scan -c mcp.json -a agent.yaml -t tools.json --format json --out week1.json

# Week 2: compare against it, see what changed
apl scan -c mcp.json -a agent.yaml -t tools.json --compare-against week1.json

# In CI: only fail the build when the current scan introduces a NEW finding
# at medium or above. Pre-existing findings are visible in the report but
# don't block the build.
apl scan -c mcp.json -a agent.yaml -t tools.json \
  --compare-against week1.json --fail-on-new medium
```

## Output

- **Markdown**: a `## Changes since last scan` section above `## Summary`, with headline counts and lists of new and resolved finding IDs.
- **JSON**: a top-level `delta` key with `new`, `resolved` and `unchanged` arrays of finding IDs.
- **SARIF**: no delta is emitted. SARIF has its own suppression and baseline model; aligning with it is a separate roadmap item.

## Errors

| Situation | Exit code | Message |
|---|---|---|
| Baseline file does not exist | 2 | `error: baseline not found: <path>` |
| Baseline is not valid JSON | 2 | `error: baseline is not valid JSON: <path>: <reason>` |
| Baseline has no findings list | 2 | `error: baseline has no findings list: <path>` |
| Baseline findings cannot be parsed | 2 | `error: baseline findings could not be parsed: <path>: <reason>` |

## Roadmap

- `--fail-on-new <severity>` — exit 1 only when a *new* finding is at or above `<severity>`. Currently `--fail-on` applies to the whole current scan.