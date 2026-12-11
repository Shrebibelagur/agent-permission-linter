# Delta reports — scope

## Problem

`apl scan` tells you what's wrong *now*. The most common enterprise follow-up ask is *what changed since last week?*. A list of unchanged findings is noise; a list of new findings is the day's work. Without delta support, every weekly scan buries the signal.

## Goals

- Compare a current scan against a prior one and surface new, resolved and unchanged findings.
- Zero infrastructure: no server, no database, no state. The previous scan is just a file the user points at.

## Non-goals (for the first cut)

- Auto-saving previous scans somewhere apl manages. Users keep their own files.
- Field-level diffs ("severity bumped medium to high"). Add when someone asks.
- SARIF baselines. JSON only. SARIF support is a roadmap item.
- Trend analytics, charts, time series.
- Cross-tenant comparison.

## User-facing design

### New flag

`apl scan --compare-against <previous.json>`

- Argument is a path to a JSON report produced by a previous `apl scan --format json`.
- If the file doesn't exist or isn't a valid apl JSON report: exit 2 with a clear error. Don't silently skip.
- If `--compare-against` is set but no finding changes shape, that's fine — the delta shows "0 new, 0 resolved".

### Matching rule

Two findings match across scans iff their `Finding.id` is equal.

Rationale: `Finding.id` is already a stable hash of rule_id + subject (see models.py line 239). It's the right unit of identity for a finding, and reusing it means no new matching logic to maintain.

If the hash algorithm ever changes, the baseline from an older apl version won't match anything in the new scan — everything shows as "new". That's a documented limitation and the minor-release upgrade note will flag it.

### Output

Three buckets at the top of the report:

- **New findings** — in current scan, not in baseline.
- **Resolved findings** — in baseline, not in current scan.
- **Unchanged findings** — in both.

Rendered:

- **Markdown report**: a new "Delta" section at the top, before "Summary", with three subheadings.
- **JSON report**: a `delta` key at the top level, with `new`, `resolved`, `unchanged` as arrays of Finding IDs.
- **SARIF report**: delta is not emitted (SARIF has its own suppression/baseline model; cross with it later).

### CI exit codes

`--fail-on` keeps its current meaning (fails if any finding in the current scan is at or above the threshold). Delta does not change exit codes in v1.

Future: `--fail-on-new <severity>` — fails only if a *new* finding is at or above the threshold. Deferred.

## Implementation sketch

New module `src/apl/delta.py`:

```python
class Delta(BaseModel):
    new: list[str]        # Finding.id values
    resolved: list[str]   # Finding.id values
    unchanged: list[str]  # Finding.id values

def compute_delta(current: ScanReport, baseline: ScanReport) -> Delta:
    current_ids = {f.id for f in current.result.findings}
    baseline_ids = {f.id for f in baseline.result.findings}
    return Delta(
        new=sorted(current_ids - baseline_ids),
        resolved=sorted(baseline_ids - current_ids),
        unchanged=sorted(current_ids & baseline_ids),
    )
```

New CLI option on `scan`:
```python
compare_against: Annotated[
    Path | None,
    typer.Option("--compare-against", help="Path to a previous JSON report to diff against")
] = None
```

Wire through `_run_scan` → pass the loaded baseline into `render()` → renderers emit the delta section.

## Open questions (to resolve before coding)

1. Where in the Markdown report does the Delta section sit — above or below the Summary table?
2. Do we include a "Delta" line in the SARIF `invocations.toolExecutionNotifications` so SARIF consumers at least know a comparison was done?
3. Minimum shape validation on the baseline file: do we require `schema_version` to match exactly, or just "readable as ScanReport"?

## Test plan

- Unit tests for `compute_delta` on hand-built ScanReports: no change, all-new, all-resolved, mixed.
- Snapshot tests for Markdown and JSON renderers with and without `--compare-against`.
- Integration: run two scans against the same fixture (first with --strict, second without) and verify severities move findings between buckets correctly.

## Breakdown by session

- **Session 1 (1h):** `apl/delta.py` helper + unit tests.
- **Session 2 (1h):** CLI flag wiring + load/validate baseline + JSON renderer.
- **Session 3 (1h):** Markdown renderer + snapshot tests + docs/delta.md + PR.