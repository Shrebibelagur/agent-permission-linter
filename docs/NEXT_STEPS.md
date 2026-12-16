# Next steps (resume here)

Done: Phases 1-3 (mock), rules APL-001/002/004/005/006/007/010, scan CLI + reports, Entra collector (mock),
R2 severity fix, classifier v2 (schema signals), APL-001 hardening. 998 tests (997 pass, 1 skipped), pushed to main.

Next, in this order:
1. Live Entra test in the lab tenant (read-only app: Application.Read.All + Directory.Read.All,
   secret via Read-Host, never in a file, delete the secret/app afterwards).
2. Rules APL-003, 009 (Entra data).
3. Held-out set #4 from real MCP tool lists (blind, measure once). Sets #1-#3 are dev sets.
4. Phase 4 reasoning agent, then CI/packaging and docs.
5. Report prompt-injection warnings as findings in the report; currently a parser warning only (Markdown/JSON); not a finding, not in SARIF. (from competitor teardown 2026-11-04)
6. Check for plaintext secrets in MCP client configs. (from competitor teardown 2026-11-04)
7. Check for npx -y silent execution and unpinned package versions. (from competitor teardown 2026-11-04)
8. Name unused tools-file keys ("tools file entry 'other' matches no server"). (from Fri 13 batch)
9. Add "tools loaded: N" per server to the report. (from Fri 13 batch)

Known limits to put in the threat model: rename evasion (C3), trusted agreement (E7),
coarse "network" capability, parameters hidden in $ref/anyOf/oneOf/allOf, live mode untested.

To resume: cd to the project folder, activate .venv, git pull, then run claude.

## Privacy and supply-chain roadmap (from 2026-11-14 threat-model review)

10. Extend redactor to agent.yaml free-text fields (purpose, justification, env_keys). 0.2.0.
11. Add --extra-secret-patterns flag for user-supplied regex. 0.2.0.
12. Integrate gitleaks for broader secret-shape coverage. 0.3.0.
13. Add --strict flag: refuse --show-ids / --show-urls, no raw IDs or URLs ever. 0.2.0.
14. Record pseudonymised tenant ID in report header. 0.3.0.
15. Warn or refuse if TENANT_ID differs from a previously-seen tenant on the same install. 0.3.0.
16. Store salt in OS keyring (Windows Credential Manager, macOS Keychain, libsecret). File fallback for CI. 0.3.0.
17. Argon2 or scrypt KDF on salt load; apl id-salt rotate command. 0.4.0.

## Supply-chain hardening

18. CycloneDX SBOM output on release. 0.2.0.
19. Sigstore signing on release wheels and tags via GitHub Actions. 0.2.0.
20. Reproducible build process. 0.3.0+.
21. Private vulnerability reporting enabled on repo. Done 2026-11-16.
22. Vulnerability disclosure process in SECURITY.md (response SLA, PGP key, acknowledgements). 0.2.0.
23. Third-party security audit. 1.0+ territory.


## v0.4.0 candidates (added during v0.3.0 development)

24. User-configurable high-impact admin-consent scopes for APL-013. Likely `.apl/scopes.yaml` with a `high_impact_admin_consent:` list that augments the built-in list; also allows users to add tenant-defined custom scopes (e.g. `MyApp.Admin.All`). (from 2026-12-13 session)
25. Custom scope support for other rules (APL-006 justifications already supports this; APL-013 needs equivalent). (from 2026-12-13 session)


## v0.4.0+ candidates (added 2026-12-15)

26. Rule that reads Microsoft Defender's "discovered local agent"
    identities (Claude Code, GitHub Copilot CLI, OpenAI Codex etc.)
    and audits their assigned Entra Agent ID permissions. (triggered
    by Microsoft rollout completing December 2026)
27. Positioning blog post: how apl complements the Microsoft Entra
    Agent ID expansion to 11 vendor platforms (Salesforce
    Agentforce, Amazon AgentCore, Google Vertex AI, Databricks,
    Snowflake, Anthropic Claude Managed Agents, OpenAI, Oracle,
    SAP, ServiceNow, UiPath) — apl's audit scope grows ~10x
    without a code change.
28. Publish a `.pre-commit-hooks.yaml` at repo root so teams can
    pin apl via pre-commit. Hook id: `apl-scan`, args:
    `["--render", "json"]`. Pattern spotted in mcpxray-cli.
    (shipped 2026-12-15)29. APL-005 tiered lifetime severity. Today any lifetime over 180 days is
    low, so a 2-year secret rates the same as a 190-day one. Add a 365-day
    tier at medium, make both thresholds configurable in agent.yaml
    (max_secret_lifetime_days), and raise severity one level when the app
    has no owner (as APL-006 does). No-expiry and expired stay medium.
    (added 2026-12-16)
29. APL-005 tiered lifetime severity. Today any lifetime over 180 days is
    low, so a 2-year secret rates the same as a 190-day one. Add a 365-day
    tier at medium, make both thresholds configurable in agent.yaml
    (max_secret_lifetime_days), and raise severity one level when the app
    has no owner (as APL-006 does). No-expiry and expired stay medium.
    (added 2026-12-16)
