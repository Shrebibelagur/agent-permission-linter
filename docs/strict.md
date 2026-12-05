# `--strict` mode

`apl scan --strict` escalates borderline findings so they show up at a severity threshold that a non-strict run would miss. Use it in CI when you want a lower tolerance for ambiguity.

## What changes

### Rule-specific severity bumps (violations only)

| Rule    | Default severity | Under `--strict` | What the rule flags                           |
| ------- | ---------------- | ---------------- | --------------------------------------------- |
| APL-002 | medium           | high             | Shared agent with wide scopes                 |
| APL-005 | low              | medium           | Unused or stale credential                    |
| APL-006 | medium           | high             | Wildcard or over-broad scope                  |
| APL-007 | medium           | high             | Tool capability exceeds declared purpose      |

A finding is only bumped when its current severity is below the strict target. A finding already at `high` or `critical` stays where it is.

### Review-required promotion

A finding with `status = review_required` and `confidence >= 0.80` is promoted to:
- `status = violation`
- `severity = low`

The idea: the classifier was confident enough to call it, but the rule still couldn't finish the check. `--strict` says "treat that as a real finding worth acting on" instead of parking it for review.

Lower-confidence review_required findings are left alone.

## What does NOT change

- Rules not in the bump table keep their default severity.
- `--fail-on` still works the same way — it reads the post-strict severity.
- Report format, finding IDs, fixes, evidence and suggested mappings are untouched.
- No new findings are generated. `--strict` only reshapes existing ones.

## When to use it

- **CI gating**: pair with `--fail-on medium` to block merges on findings `--strict` would promote.
- **Pre-release scans**: get a stricter view before a release, without changing rule defaults.
- **Reviews**: when you want borderline things on the page rather than in the "Not evaluated" footer.

## When NOT to use it

- Day-one adoption on an existing noisy tenant — you'll surface more than you can act on. Fix the defaults first, then turn on `--strict` in CI.