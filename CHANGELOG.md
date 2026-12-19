# Changelog

All notable changes to **WorkflowGuard** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-18

### Added
- Static YAML workflow scanner using [`yaml`](https://github.com/eemeli/yaml) with 1-based line and column reporting.
- Security rules:
  - `WG001` — Broad or missing `GITHUB_TOKEN` permissions.
  - `WG002` — Actions, reusable workflows, and `docker://` images not pinned to full commit SHAs or digests.
  - `WG003` — Unsafe `pull_request_target` checkouts (`with.ref` and `with.repository`) and execution.
  - `WG004` — Untrusted `${{ ... }}` expression interpolation in `run:` scripts.
  - `WG005` — `actions/checkout` persisting credentials unnecessarily.
  - `WG006` — Broad secret exposure (`secrets: inherit`, `toJSON(secrets)` in `env:`/`with:`/`run:`, workflow/job `env:` secrets, and bracket notation).
- CLI and GitHub Action entrypoint (`dist/index.cjs`) with `text`, `github`, and `json` formats.
- Inline GitHub Actions annotations, Markdown job summary (`GITHUB_STEP_SUMMARY`), and action outputs (`GITHUB_OUTPUT`).
- JSON configuration (`.github/workflowguard.json`) and baseline/allowlist support (`.github/workflowguard-baseline.json`) with expiration dates.
- Strict CLI flag/value validation, baseline `expires` calendar-date validation, and unit/integration test suite (21 tests).
