# Security Policy

## Scope

WorkflowGuard is a static analysis tool designed to catch common GitHub Actions workflow misconfigurations. It does not execute workflow commands, perform network requests, or print secret values.

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in WorkflowGuard itself (for example, path traversal, symlink following, unsafe parsing, or unintended secret exposure), please report it privately rather than opening a public issue:

- Use **GitHub Private Vulnerability Reporting** under the repository's **Security** tab (`Security` → `Advisories` → `Report a vulnerability`).

Please include:

1. A clear description of the issue and its potential impact.
2. Minimal reproduction steps or a harmless sample workflow YAML file.
3. The version or commit SHA you tested against.

You can expect an initial acknowledgment as soon as possible, and please avoid publicly disclosing the issue until a fix is available.
