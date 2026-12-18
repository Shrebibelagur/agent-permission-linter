# CI integration

`apl scan` is read-only, offline and exits with a predictable code (`0` ok, `1` findings at or above `--fail-on`, `2` error). That makes it a clean fit for any CI system: check out the repo, install `apl`, run it against committed configs, upload the report.

The examples below assume you commit at least one MCP client config (and optionally an `agent.yaml`) under a `security/` directory in your repository. Adjust paths to suit.

---

## GitHub Actions

Create `.github/workflows/apl-scan.yml`:

```yaml
name: APL scan

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  apl:
    name: Agent Permission Linter
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write  # for SARIF upload
    steps:
      - uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.13"

      - name: Install apl
        run: pip install agent-permission-linter

      - name: Run scan
        run: |
          apl scan \
            --config security/mcp_config.json \
            --agent security/agent.yaml \
            --tools security/tools.json \
            --format sarif \
            --out apl.sarif \
            --fail-on medium

      - name: Upload SARIF to GitHub code scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: apl.sarif
          category: apl
```

Findings appear in the **Security** tab (Code scanning alerts).

---

## Azure DevOps

Create `.azure-pipelines/apl-scan.yml`:

```yaml
trigger:
  branches:
    include:
      - main

pr:
  branches:
    include:
      - main

pool:
  vmImage: ubuntu-latest

steps:
  - task: UsePythonVersion@0
    inputs:
      versionSpec: "3.13"

  - script: pip install agent-permission-linter
    displayName: Install apl

  - script: |
      apl scan \
        --config security/mcp_config.json \
        --agent security/agent.yaml \
        --tools security/tools.json \
        --format sarif \
        --out $(Build.ArtifactStagingDirectory)/apl.sarif \
        --fail-on medium
    displayName: Run scan

  - task: PublishBuildArtifacts@1
    condition: always()
    inputs:
      PathtoPublish: $(Build.ArtifactStagingDirectory)/apl.sarif
      ArtifactName: apl-sarif
```

---

## Jenkins

Add a declarative pipeline stage:

```groovy
pipeline {
    agent any
    stages {
        stage('APL scan') {
            steps {
                sh 'python -m venv .venv'
                sh '. .venv/bin/activate && pip install agent-permission-linter'
                sh '''
                    . .venv/bin/activate
                    apl scan \
                        --config security/mcp_config.json \
                        --agent security/agent.yaml \
                        --tools security/tools.json \
                        --format sarif \
                        --out apl.sarif \
                        --fail-on medium
                '''
            }
            post {
                always {
                    archiveArtifacts artifacts: 'apl.sarif', allowEmptyArchive: true
                }
            }
        }
    }
}
```

---

## Flag reference for CI

| Flag | Recommended value | Why |
| --- | --- | --- |
| `--format` | `sarif` | Machine-readable, widely supported by security tools and dashboards. |
| `--out` | explicit path | Keep the file where your artifact uploader can find it. |
| `--fail-on` | `medium` to start, `low` once clean | Defines what counts as a build-breaking finding. |
| `--strict` | add in a nightly scheduled run | Catches borderline findings a PR run would miss. See `docs/strict.md`. |
| `--anonymise-names` | when sharing reports outside the team | Redacts display names, server names and agent.yaml free-text. |

## Entra data in CI

Live Entra access (`--entra`) requires `TENANT_ID`, `CLIENT_ID` and `CLIENT_SECRET`. Store these as CI secrets, never in the repo. The service principal needs `Application.Read.All` and `Directory.Read.All`, plus `Policy.Read.All` if you want APL-011 (Conditional Access) evaluated; without it that rule is skipped and nothing else changes. It needs no other permission, and the Graph client in `apl` refuses any non-GET request.

For regulated environments where live network access from CI is disallowed, use `--entra-mock DIR` with a nightly job that collects fresh Graph snapshots into the directory.

## Pre-commit hook

Teams running apl against the same tenant repeatedly can pin it via
[pre-commit](https://pre-commit.com/). Add this to your
`.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/Shrebibelagur/agent-permission-linter
    rev: v0.3.0
    hooks:
      - id: apl-scan
```

The hook runs `apl scan --render json` at the `pre-push` stage, so a
full scan does not slow every commit. It fails the push when the
scan exits non-zero (see the exit codes reference above).

To extend the arguments — for example to gate only on new findings
against a baseline — add an `args:` block:

```yaml
    hooks:
      - id: apl-scan
        args:
          - --compare-against=baseline.json
          - --fail-on-new=medium
          - --render=json
```

To run the hook on-demand rather than at push time:

```bash
pre-commit run apl-scan --hook-stage=manual
```

(Change `stages: [pre-push]` in your consumer config to
`stages: [manual]` for that.)