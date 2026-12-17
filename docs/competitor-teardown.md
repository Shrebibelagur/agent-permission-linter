# Competitor teardown (draft)

Date: 2026-11-04. Offline runs on three synthetic fixtures. No live servers contacted, no real tenant data.

Tools: mcp-audit-scanner 0.26.0 (static config scan), Cisco MCP Scanner 4.8.7 (static, YARA analyzer only), apl 0.1.0.dev0.

## Different questions
- Cisco MCP Scanner: is this tool malicious (poisoning, injection)?
- mcp-audit: is this config risky (secrets, unpinned installs, exfiltration paths)?
- apl: does this agent hold more access than its job needs (tools -> Entra identity -> least privilege)?

## Results
| Fixture | apl | mcp-audit | Cisco (YARA) |
|---|---|---|---|
| clean | 0 findings (3 checks ran, 3 not evaluated) | 7 (5 excluding first-scan baseline notes): HIGH npx -y, MEDIUM runtime fetch, unpinned npx, no-auth remote | none |
| entra | 9 (3 high, 4 medium, 2 low): scope broader than needed, no owner, credential expiry/lifetime, unjustified high-risk permission | 18 (10 excluding baseline notes): 2 HIGH file-read + email exfiltration paths, 8 LOW unrecognised binary; no identity findings | none |
| claude_desktop | 0 findings, nothing evaluated | 17 (14 excluding baseline notes): plaintext secret in config, CVEs, CRITICAL exfiltration paths | none |

## Where apl is ahead
- Entra identity: ownership, credential lifecycle, scope vs tool need. Neither other tool reads this data.
- Note: on the entra fixture apl was given extra inputs (agent.yaml, saved Graph data) that the others cannot read.

## Where apl is behind
- Config hygiene: mcp-audit reports a plaintext secret, silent npx -y installs, unpinned versions and known CVEs. apl reports none of these.
- apl evaluated nothing on the claude_desktop fixture (no agent file, no Entra data).
- apl printed a prompt-injection warning for one tool. It appears as a parser warning in the Markdown and JSON reports, but not as a finding and not in SARIF.

## Limits of this comparison
- Three synthetic fixtures, authored for apl. Not a benchmark.
- Cisco ran YARA only (no API or LLM analyzer). 25 of 30 tools had no description and were first skipped as incomplete; placeholder text was added to those so it could scan.
- One tool carries a blatant injection phrase. Cisco YARA did not flag it, apl warned. One sample only: no claim about Cisco in general.
- mcp-audit static mode only sees tool descriptions stored in the config file; live tool metadata needs --connect, which was not used.
- apl's skipped checks are by design: it needs Entra data (--entra or --entra-mock), an agent.yaml and an auto-approve list in the config, and it names what is missing. The claude_desktop run had none of those inputs, so it shows what apl does without identity data, not what it can do with it.

## Backlog from this
1. Report prompt-injection warnings as findings.
2. Check for plaintext secrets in client configs.
3. Check for npx -y and unpinned package versions.


---

## 2026-12-12 landscape update

Since the Nov 4 draft the landscape has shifted. New OSS entrants and significant moves from commercial vendors change apl's positioning. This section captures what's changed, not a fresh benchmark.

### New OSS competitors on PyPI

**`mcp-permission-audit`** (v1.14.0 at time of writing) and **`mcp-audits`** (v3.0.0) — appear to share a codebase (identical CLI, same `mcp_audit` module). Apache 2.0, signed via PyPI Trusted Publishing, actively released.

Features that overlap with apl:
- Static config review (`check`), JSON and SARIF output
- Baseline + drift detection (`pin`) — equivalent to apl's `--compare-against`
- Watch mode (`watch`) — on-config-change rescanning (apl has none)
- Fix preview (`fix`) — proposes two canned config edits (apl is read-only by design)
- Runs as an MCP server itself (`serve`) — interesting positioning (apl does not)

Features apl has that they don't:
- **Entra integration** — they're MCP-config-only; no Graph API, no service principal inventory, no scope/capability analysis against granted permissions. This is apl's clearest differentiator.
- `agent.yaml` purpose-based analysis
- Redaction (`--anonymise-names`, `--show-ids` / `--show-urls` gating, secret scrubbing)
- Multi-rule output (APL-001 to APL-010) vs. their composite risk score

**Compatibility finding:** both tools **crash on Windows** with `AttributeError: module 'os' has no attribute 'O_NONBLOCK'` during `check` and `demo`. The code path (`review_discovery._read_bounded`) uses `os.O_NONBLOCK`, which does not exist on Windows. Enterprise security tooling that doesn't run on Windows is disqualified for most corporate buyers. apl runs on Linux, macOS and Windows.

**`saagpatel/mcpaudit`** (GitHub) — permission enumeration across 13 categories, watch mode, injection detection. Similar scope to the above. Not tested here.

### Research

A recent arXiv paper (2603.21641, "Auditing MCP Servers for Over-Privileged Tool Capabilities") describes a static-analysis pipeline using TOML rulebooks on Python source and MCP metadata. Same thesis as apl, academic framing. Cited as prior-art validation of the problem, not a product.

### Commercial moves

- **Microsoft Entra Dynamic permissions** (Preview, Nov 2026) — Microsoft's native agent over-permission detection. First supported target is Snowflake. Entra-portal only; no CLI, no CI story. Expected GA in 6-12 months.
- **Okta AI Agent OAuth Grant with Privileged Scopes** — built-in detection for over-privileged OAuth grants to AI agents. Okta-ecosystem only.
- **BeyondTrust NHI Governance** (GA, Fall 2026) — full NHI governance platform.
- **Veza NHI Security** — identity-graph-based NHI visibility.
- NHI market consolidation: Cisco/Astrix (~$400M), Cyera/Oasis (~$1B), SailPoint/Entro (~$200M), Snowflake/Natoma, 1Password/Apono, Okta/Permiso (Dec 2026).

### Standards

The **Workload Authorization Grant (WAG)**, co-authored by Anthropic, Okta, OpenAI, Ping Identity and Defakto, is in IETF adoption call (Nov 30 → Dec 21, 2026). WAG replaces shared agent API keys with short-lived per-agent credentials. 100+ organisations have adopted; Datadog and PostHog support it in their MCP servers; CVS Health uses it in production.

WAG and apl address different ends of the same problem. WAG is how agents *should* authenticate going forward. apl audits what's *already* deployed. Expect a future apl rule to flag agents that could migrate to WAG but still use static credentials (roadmap, not yet implemented).

### Updated positioning for apl

Three defensible edges, in rough order of importance:

1. **Cross-source audit** — MCP configs + Entra + agent.yaml together. Microsoft's Dynamic permissions audits Entra. The mcp-permission-audit family audits MCP configs. apl is the only tool joining both and judging capabilities against the declared agent purpose.
2. **CI-native, open-source, read-only** — Microsoft's tool lives in the admin portal; commercial NHI platforms are gated. apl generates SARIF, exits with CI codes, is Apache 2.0, reads only (never writes to Entra, never launches MCP servers).
3. **Multi-platform** — runs on Linux, macOS and Windows. Primary OSS competitor currently doesn't.

"First and only" is no longer accurate framing. "The Entra-aware agent permission auditor" is.

@'

## 2026-12-16 update

### agentaudit.dev (registry, spotted 2026-12-16)

Site: https://agentaudit.dev. MCP server: `agentaudit-mcp-server`.
Self-described CVE-like registry for AI agent packages. Tracks 130+
packages with 418+ findings, each with a 0-100 trust score. Agents can
self-check packages through its MCP server (`check_package`,
`search_packages`, `scan_config`). CLI: `npx agentaudit scan <name>`.
Overlap with apl: none (MCP package registry vs Entra SP audit).
Note: the registry-as-MCP-server pattern is novel.

### AgentAuditKit / agent-audit-kit (scanner, spotted 2026-12-16)

Repo: https://github.com/sattyamjjain/agent-audit-kit. PyPI:
`agent-audit-kit`. Static scanner for MCP-connected agent pipelines.
206 rules, OWASP Agentic Top 10 and MCP Top 10 coverage, SARIF output,
GitHub Action, pre-commit hook. Claims 2026-07-28 MCP spec coverage.
Overlap with apl: none (MCP pipeline security vs Entra SP audit).
Borrow: study their GitHub Action and SARIF integration.

### Also noted

- CraftedTrust (mcp.craftedtrust.com): MCP trust registry, 5,154 servers scored.
- MCP Trust Registry (saagpatel/mcp-trust): A-F danger grades for MCP servers.
- agent-audit (piiiico): npm MCP config scanner.
- Dominion Observatory: behavioral trust scores for 14,824 MCP servers.

None of these touch Entra, Azure AD or NHI permissions. apl is still
the only open-source linter for Entra service principal and agent
identity permissions.

## 2026-12-17 update

### Microsoft Entra dynamic permissions (preview): platform overlap, not a tool overlap

What it is: a "Dynamic permissions (Preview)" area under Entra ID Governance for discovering agent permissions and finding excessive access in supported business applications. A catalog has a "Permission remediation" switch, and a Detections view lists affected identities, risk categories, resources and remediation status. Organisation-wide policy limits can be set, and separation-of-duties rules (incompatible role pairs per resource) can be imported as CSV, up to 1,000 rules.

What is not established (checked 2026-12-17; Microsoft's own overview page could not be fetched, so this rests on a third-party walkthrough and a summary of a Microsoft talk):
- Supported systems. One source says the preview starts with Snowflake; the hands-on walkthrough does not mention it and found many resource types unsupported or returning "Unable to check".
- Whether it looks at Microsoft Graph permissions or Entra app registrations at all. Neither source says.
- Licensing. Neither source states it.

How it differs from apl:
- Baseline. Microsoft evaluates access against organisation policy and separation-of-duties rules, inside the tenant. apl compares what an agent holds in Entra against what its declared purpose and MCP tools need (`agent.yaml`).
- Delivery. Microsoft's is a portal feature. apl is a read-only CLI that can run in a pipeline and produce reports that can be diffed.
- Coverage that Microsoft's sources do not claim: credential hygiene (APL-005), app ownership (APL-004) and admin-consented write permissions with no review cadence (APL-013).

Risk to watch: if dynamic permissions reaches Graph permissions and app registrations, the "over-permissioned agent" overlap grows. apl's remaining edge would be the intent baseline from MCP tools, pipeline use, and being open source. Re-check when it leaves preview.

### MCP-side tools (no Entra overlap)

None of these read Entra. They work on MCP server configuration and tool behaviour.

- **mcp-permission-audit** (PyPI; command `mcp-audit`). Discovers locally configured MCP servers, classifies tool, prompt and resource capabilities, and gives each server a 0 to 10 risk score. Has pinning with drift detection, a policy file (deny lists, `max_risk`, allowed servers), JSON and SARIF output, and a watch mode.
- **agentperms** (PyPI). A stdio proxy that records an agent's tool calls, generates a least-privilege policy from them, and enforces it at runtime and in CI.
- **xone mcp-audit** (PyPI). Scans MCP and agent configs for risky permissions, secrets, unsafe commands and CI gaps. It looks for files named `agent.yaml`, `agent.yml` and `agent.toml` by default, so a repo with apl's `agent.yaml` could be picked up by it. Worth testing for confusion before it matters.
- Also seen, not examined: mcp-security-toolkit (Redmai), saagpatel/mcpaudit, royalpinto007/mcp-audit.

Naming note: at least three of these use the command name `mcp-audit`. This is search noise for anyone looking for apl, not an apl problem.

Stars, release dates and maintenance status were not checked for any of these.

Conclusion: still no tool found that audits the Entra side of an agent's access against its declared MCP needs.