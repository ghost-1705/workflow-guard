<div align="center">

# WorkflowGuard

**Static security reviewer for GitHub Actions workflows — catch misconfigurations early with practical, copy-paste fixes.**

[![CI](https://github.com/ghost-1705/workflow-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/ghost-1705/workflow-guard/actions/workflows/ci.yml)
[![WorkflowGuard Review](https://github.com/ghost-1705/workflow-guard/actions/workflows/workflowguard.yml/badge.svg)](https://github.com/ghost-1705/workflow-guard/actions/workflows/workflowguard.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Node.js >= 20](https://img.shields.io/badge/node-%3E%3D20.0.0-brightgreen.svg)](https://nodejs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8-3178C6.svg)](https://www.typescriptlang.org/)

[Quick Start](#-quick-start-github-action) · [CLI Usage](#-running-locally-cli) · [Rules](#-supported-rules) · [Configuration](#-configuration) · [Baseline](#-baseline--allowlist) · [Contributing](./CONTRIBUTING.md)

</div>

---

## Why WorkflowGuard?

GitHub Actions workflows often hold write-capable tokens and production secrets, yet small YAML mistakes—like unpinned actions, unsafe `pull_request_target` checkouts, or shell interpolation of PR titles—can expose an entire repository.

**WorkflowGuard** parses `.github/workflows/*.yml` and `*.yaml` files locally with exact 1-based line and column locations, flags common security risks, explains *why* each matters, and gives concrete remediation steps.

- **Zero execution & offline-first:** Never executes workflow commands, contacts external hosts, or prints secret values.
- **GitHub-native output:** Emits inline PR annotations (`::error`, `::warning`, `::notice`), Markdown job summaries (`GITHUB_STEP_SUMMARY`), and action outputs (`GITHUB_OUTPUT`).
- **Actionable baselining:** Suppress accepted legacy findings using stable fingerprints, reasons, and auto-expiring `YYYY-MM-DD` dates.
- **Configurable gates:** Fail CI at `low`, `medium`, `high`, `critical`, or run in audit-only mode (`none`).

> **Scope note:** WorkflowGuard checks deterministic static patterns to help teams catch common workflow misconfigurations early. A passing check does not guarantee a workflow is free of other security vulnerabilities.

---

## How It Works

```mermaid
flowchart LR
    A[".github/workflows/*.yml"] --> B["YAML AST Parse (LineCounter)"]
    B --> C["Rules WG001–WG006"]
    C --> D["Baseline Filter (expiry + fingerprint)"]
    D --> E["Threshold & Parse Error Gate"]
    E --> F["text / github annotations / json"]
```

---

## Quick Start (GitHub Action)

Add `.github/workflows/workflowguard.yml` to your repository (pinning to the full 40-character commit SHA of a commit or release):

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
        id: guard
        uses: ghost-1705/workflow-guard@<full-40-char-commit-sha>
        with:
          workflows-path: ".github/workflows"
          severity-threshold: "high"
```

### Action Inputs

| Input | Default | Description |
| --- | --- | --- |
| `workflows-path` | `.github/workflows` | Directory containing workflow YAML files |
| `severity-threshold` | `high` | Minimum severity to fail the action (`low`, `medium`, `high`, `critical`, `none`) |
| `config-file` | `.github/workflowguard.json` | Optional path to JSON config file |
| `baseline-file` | `.github/workflowguard-baseline.json` | Optional path to accepted-findings baseline JSON |
| `ignore-paths` | `""` | Comma-separated filenames or glob patterns to skip |
| `fail-on-parse-error` | `"true"` | Exit nonzero when a workflow YAML file fails to parse |

### Action Outputs

| Output | Description |
| --- | --- |
| `findings-count` | Total number of active (unsuppressed) findings |
| `suppressed-count` | Number of findings suppressed by the baseline |
| `highest-severity` | Highest active severity (`none`, `low`, `medium`, `high`, `critical`) |
| `parse-errors-count` | Number of workflow files with YAML parse errors |

---

## Running Locally (CLI)

Requires **Node.js >= 20.0.0**.

```bash
git clone https://github.com/ghost-1705/workflow-guard.git
cd workflow-guard
npm install
npm run build

# Scan .github/workflows with default threshold (high)
node dist/index.cjs

# Scan with a custom directory and threshold
node dist/index.cjs --workflows-path .github/workflows --severity-threshold medium

# Machine-readable JSON output
node dist/index.cjs --format json

# Audit-only mode (report findings, exit 0 unless parse error)
node dist/index.cjs --severity-threshold none
```

### CLI Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--workflows-path <dir>` | `.github/workflows` | Directory containing workflow YAML files |
| `--severity-threshold <level>` | `high` | `low`, `medium`, `high`, `critical`, or `none` |
| `--config <file>` | `.github/workflowguard.json` | Optional JSON config file (throws if an explicit custom path is missing) |
| `--baseline <file>` | `.github/workflowguard-baseline.json` | Optional accepted-findings allowlist |
| `--ignore <patterns>` | `""` | Comma-separated filenames or globs (`*`, `**`, `?`) to skip |
| `--fail-on-parse-error` / `--no-fail-on-parse-error` | `true` | Whether malformed YAML exits nonzero |
| `--format <fmt>` | Auto (`github` in Actions, else `text`) | `text`, `github`, or `json` |
| `-h`, `--help` | — | Print help text and exit `0` |

*(Note: `--format json` prints raw `ScanResult` JSON to stdout and does not write `GITHUB_STEP_SUMMARY` or `GITHUB_OUTPUT`.)*

### Example Output

```text
$ node dist/index.cjs --workflows-path test/fixtures/vulnerable --severity-threshold high
WorkflowGuard scanned 7 file(s) (0 ignored).
[MEDIUM] WG001 test/fixtures/vulnerable/missing-permissions.yml:3:1 - Workflow does not declare top-level `permissions`; jobs without explicit permissions inherit the repository default `GITHUB_TOKEN` permissions.
  Why: Depending on repository settings, default `GITHUB_TOKEN` permissions can grant broad read/write access across contents, packages, and pull requests to every step and third-party action.
  Fix: Set `permissions: {}` (or `permissions: { contents: read }`) at the workflow level and grant only the minimum required scopes per job.
  Fingerprint: WG001:test/fixtures/vulnerable/missing-permissions.yml:missing-top-permissions
[HIGH] WG004 test/fixtures/vulnerable/script-injection.yml:15:14 - Job 'check-title' step 'Echo untrusted PR title' interpolates `${{ github.event.pull_request.title }}` directly into a `run:` script.
  Why: GitHub Actions expands `${{ ... }}` before the shell parses the command. An attacker who controls the PR title, branch name, comment, or commit message can break out of quotes and inject arbitrary shell commands.
  Fix: Assign the expression to a step environment variable and quote it in shell:
       ```yaml
       env:
         UNTRUSTED_INPUT: ${{ github.event.pull_request.title }}
       run: |
         printf '%s\n' "$UNTRUSTED_INPUT"
       ```
  Fingerprint: WG004:test/fixtures/vulnerable/script-injection.yml:job:check-title:Echo untrusted PR title:github.event.pull_request.title
...
Result: 13 active finding(s), highest severity=critical, threshold=high -> FAIL
```

---

## Configuration

Create `.github/workflowguard.json`:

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

- **Precedence (highest → lowest):** CLI flags → Action `INPUT_*` values → `.github/workflowguard.json` → defaults.
- `ignorePaths` is **merged and deduplicated** across config file, Action input, and CLI `--ignore`.
- `disabledRules` is configured only in `.github/workflowguard.json` (e.g., `["WG005"]`).

---

## Baseline / Allowlist

Use `.github/workflowguard-baseline.json` to record accepted findings without hiding new ones:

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

- Omit `fingerprint` to accept all findings for a given `ruleId` + `file` (use `"*"` for all files).
- `expires` must be a valid `YYYY-MM-DD` date; expired entries stop suppressing automatically.

---

## Supported Rules

| Rule ID | Name | Severities | What It Checks & Safer Alternative |
| --- | --- | --- | --- |
| `WG001` | Broad or missing permissions | `medium`, `critical` | Missing top-level `permissions`, `permissions: write-all`, or broad/sensitive write scopes inherited by jobs. **Fix:** Set top-level `permissions: {}` (or `contents: read`) and grant minimal scopes per job. |
| `WG002` | Action not pinned to full commit SHA | `medium`, `high` | Third-party actions, reusable workflows, or `docker://` images using mutable tags/branches or malformed digests instead of 40-char commit SHAs (or `@sha256:<64-hex>`). **Fix:** Pin to `@<40-char-sha> # vX.Y.Z`. |
| `WG003` | Unsafe `pull_request_target` usage | `high`, `critical` | `pull_request_target` workflows checking out untrusted PR head refs or fork `with.repository` values, or checking out and executing scripts/local actions. **Fix:** Use `pull_request` for untrusted code builds, or split into `pull_request` + `workflow_run`. |
| `WG004` | Untrusted expression in `run` script | `medium`, `high`, `critical` | Direct `${{ ... }}` interpolation of PR titles/bodies/branches, issue/comment/review/discussion bodies, commit messages, or inputs inside `run:` shell commands. **Fix:** Pass the expression via step `env:` and quote `"$VAR"`. |
| `WG005` | Checkout persists credentials | `low`, `medium` | `actions/checkout` without `persist-credentials: false` when later steps do not run git write commands (`git push`, `git commit`, `git tag`, `gh release`). **Fix:** Add `persist-credentials: false`. |
| `WG006` | Broad secret exposure | `medium`, `high`, `critical` | `secrets: inherit`, `toJSON(secrets)` (in `env:`, `with:`, or `run:`), workflow-level `env:` secrets, or multi-step job-level `env:` secrets (including bracket notation `secrets['...']`). **Fix:** Scope secrets explicitly to the single step or input that needs them. |

---

## Known Limitations

- **Static single-file scope:** Does not resolve or fetch remote reusable workflows (`owner/repo/.github/workflows/...@sha`) or composite actions to inspect their internal steps.
- **Shell heuristic boundaries:** `WG004` checks known untrusted GitHub event fields; custom action outputs or indirect file writes are not tracked across steps via taint analysis.
- **Checkout credential heuristic:** `WG005` suppresses warnings when subsequent `run:` steps contain `git push`/`git commit`/`git tag`/`gh release`, but third-party actions that implicitly push using `.git/config` credentials may require a baseline entry or `persist-credentials: true`.
- **Single-directory scan:** Scans top-level `.yml`/`.yaml` files directly inside `workflows-path` (matching GitHub Actions behavior) and skips symlinks.

---

## Development

```bash
npm run typecheck   # TypeScript strict check
npm run lint        # ESLint across src/ and test/
npm test            # Vitest test suite
npm run build       # Bundle CLI & Action to dist/index.cjs
```

See [CONTRIBUTING.md](./CONTRIBUTING.md) for adding new rules, [SECURITY.md](./SECURITY.md) for reporting vulnerabilities, and [CHANGELOG.md](./CHANGELOG.md) for release history.

## License

[MIT](./LICENSE) © 2026 WorkflowGuard Contributors
