# WorkflowGuard

**WorkflowGuard** is an open-source GitHub Action and CLI tool that statically reviews GitHub Actions workflow files under `.github/workflows/` and reports security risks with concrete, practical fixes.

> **Scope note:** WorkflowGuard evaluates deterministic static patterns to help teams catch common workflow misconfigurations early. A passing check does not prove a workflow is "secure" or free of other vulnerabilities.

## Features

- Scans `.yml` and `.yaml` workflow files using the maintained [`yaml`](https://github.com/eemeli/yaml) parser with preserved 1-based line and column locations.
- Never executes workflow commands, contacts external targets, or prints secret values.
- Emits GitHub Actions annotations (`::error`, `::warning`, `::notice`), job summaries (`GITHUB_STEP_SUMMARY`), and action outputs (`GITHUB_OUTPUT`).
- Configurable failure severity threshold (`low`, `medium`, `high`, `critical`, `none`).
- Baseline / allowlist support for accepted findings with optional reasons and expiration dates.

## Quick Start (GitHub Action)

Add `.github/workflows/workflowguard.yml` to your repository (pinning to the full commit SHA of a release):

```yaml
name: WorkflowGuard Review

on:
  pull_request:
    paths:
      - ".github/workflows/**"
  workflow_dispatch:

permissions:
  contents: read

jobs:
  workflow-guard:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - name: Checkout repository
        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          persist-credentials: false

      - name: Run WorkflowGuard
        uses: your-org/workflow-guard@<full-40-char-commit-sha>
        with:
          workflows-path: ".github/workflows"
          severity-threshold: "high"
```

## Running Locally (CLI)

```bash
npm install
npm run build
node dist/index.cjs --workflows-path .github/workflows --severity-threshold medium
```

CLI flags:

| Flag | Default | Description |
| --- | --- | --- |
| `--workflows-path <dir>` | `.github/workflows` | Directory containing workflow YAML files |
| `--severity-threshold <level>` | `high` | `low`, `medium`, `high`, `critical`, or `none` |
| `--config <file>` | `.github/workflowguard.json` | Optional JSON config file |
| `--baseline <file>` | `.github/workflowguard-baseline.json` | Optional accepted-findings allowlist |
| `--ignore <patterns>` | `""` | Comma-separated file names or glob patterns to skip |
| `--fail-on-parse-error` / `--no-fail-on-parse-error` | `true` | Whether malformed YAML exits nonzero |
| `--format <fmt>` | Auto (`github` in Actions, else `text`) | `text`, `github`, or `json` |

## Configuration & Baseline

### `.github/workflowguard.json`

```json
{
  "workflowsPath": ".github/workflows",
  "severityThreshold": "high",
  "baselineFile": ".github/workflowguard-baseline.json",
  "ignorePaths": ["experimental-*.yml"],
  "disabledRules": [],
  "failOnParseError": true
}
```

Precedence order (highest to lowest): CLI flags -> Action `INPUT_*` values -> `.github/workflowguard.json` -> defaults.

### `.github/workflowguard-baseline.json`

Use a baseline file to record accepted findings without hiding new issues. Copy the `fingerprint` from the CLI output (or omit `fingerprint` to accept all findings for a given `ruleId` + `file`):

```json
{
  "entries": [
    {
      "ruleId": "WG002",
      "file": ".github/workflows/legacy.yml",
      "fingerprint": "WG002:.github/workflows/legacy.yml:job:build:actions/cache@v4",
      "reason": "Scheduled for SHA pinning in Q1 cleanup",
      "expires": "2027-03-01"
    }
  ]
}
```

Expired entries (`expires` in `YYYY-MM-DD`) automatically stop suppressing findings.

## Supported Rules

| Rule ID | Name | Default Severities | What It Checks & Safer Alternative |
| --- | --- | --- | --- |
| `WG001` | Broad or missing permissions | `medium`, `critical` | Missing top-level `permissions`, `permissions: write-all`, or broad multi-job write scopes. **Fix:** Set top-level `permissions: {}` (or `contents: read`) and grant minimal scopes per job. |
| `WG002` | Action not pinned to full commit SHA | `medium`, `high` | Third-party actions, reusable workflows, or `docker://` images using mutable tags/branches instead of 40-char commit SHAs (or `@sha256:...`). **Fix:** Pin to `@<40-char-sha> # vX.Y.Z`. |
| `WG003` | Unsafe `pull_request_target` usage | `high`, `critical` | `pull_request_target` workflows checking out PR head refs (`github.event.pull_request.head.*`, `github.head_ref`, `refs/pull/`) or checking out and executing scripts. **Fix:** Use `pull_request` for untrusted code builds, or split into `pull_request` + `workflow_run`. |
| `WG004` | Untrusted expression in `run` script | `medium`, `high`, `critical` | Direct `${{ ... }}` interpolation of PR titles/bodies/branches, issue/comment bodies, commit messages, or inputs inside `run:` shell commands. **Fix:** Pass the expression through step `env:` and quote `"$VAR"`. |
| `WG005` | Checkout persists credentials | `low`, `medium` | `actions/checkout` without `persist-credentials: false` when later steps do not run git write commands (`git push`, `git commit`, `git tag`). **Fix:** Add `persist-credentials: false`. |
| `WG006` | Broad secret exposure | `medium`, `high`, `critical` | `secrets: inherit`, `toJSON(secrets)`, workflow-level `env:` secrets, or multi-step job-level `env:` secrets. **Fix:** Scope secrets explicitly to the single step or reusable-workflow input that requires them. |

## Known Limitations

- **Static single-file scope:** WorkflowGuard does not resolve or fetch remote reusable workflows (`owner/repo/.github/workflows/...@sha`) or composite actions to inspect their internal steps.
- **Shell heuristic boundaries:** `WG004` checks known untrusted GitHub event fields; custom action outputs or indirect file writes are not tracked across steps via taint analysis.
- **Checkout credential heuristic:** `WG005` suppresses warnings when subsequent `run:` steps contain `git push`/`git commit`/`git tag`/`gh release`, but third-party actions that implicitly push using `.git/config` credentials may require a baseline entry or `persist-credentials: true`.
- **Single-directory scan:** Scans top-level `.yml`/`.yaml` files directly inside `workflows-path` (matching GitHub Actions behavior, which ignores nested subdirectories under `.github/workflows/`), and skips symlinks.

## Contributing Rules

See [CONTRIBUTING.md](./CONTRIBUTING.md) for instructions on adding new rules, fixtures, and tests.
