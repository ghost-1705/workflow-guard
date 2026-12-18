# Contributing to WorkflowGuard

Thank you for contributing to WorkflowGuard! Keep rules deterministic, easy to understand, and free of network calls or code execution.

## Development Setup

```bash
npm install
npm run typecheck
npm run lint
npm test
npm run build
```

## How to Add a Security Rule

1. **Create a rule module** under `src/rules/<rule-name>.ts` implementing the `Rule` interface from `src/types.ts`:
   - Assign the next sequential ID (e.g. `WG007`).
   - Use `src/yaml-helpers.ts` and `context.lineCounter` so every finding has an accurate 1-based `line` and `column`.
   - Include a clear `message`, `whyItMatters`, practical `recommendation`, and a stable `fingerprint` that avoids volatile line numbers.
   - Never log or embed secret values in findings.
2. **Register the rule** in `ALL_RULES` inside `src/rules/index.ts`.
3. **Add fixtures and tests**:
   - Add a vulnerable-but-harmless fixture in `test/fixtures/vulnerable/`.
   - Add or verify a safe counterpart so false positives are caught.
   - Add focused tests in `test/rules.test.ts`.
4. **Update documentation**:
   - Document the new rule in `README.md` under **Supported Rules** and update **Known Limitations** if applicable.
5. **Verify everything passes**:
   - Run `npm run typecheck && npm run lint && npm test && npm run build`.
