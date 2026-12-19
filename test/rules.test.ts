import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { scanWorkflowContent } from "../src/scanner.js";

const FIXTURES_DIR = path.resolve(process.cwd(), "test", "fixtures");
const EXAMPLES_DIR = path.resolve(process.cwd(), "examples", "safe-workflows");
const REPO_WORKFLOWS_DIR = path.resolve(process.cwd(), ".github", "workflows");

function scanFixture(relPath: string) {
  const fullPath = path.join(FIXTURES_DIR, relPath);
  const content = readFileSync(fullPath, "utf8");
  return scanWorkflowContent(relPath, content);
}

describe("WorkflowGuard security rules", () => {
  it("reports zero findings on safe pinned demo and repository workflows", () => {
    for (const file of [
      path.join(EXAMPLES_DIR, "ci-pinned.yml"),
      path.join(REPO_WORKFLOWS_DIR, "ci.yml"),
      path.join(REPO_WORKFLOWS_DIR, "workflowguard.yml"),
      path.join(FIXTURES_DIR, "safe", "pr-labeler-no-checkout.yml"),
    ]) {
      const content = readFileSync(file, "utf8");
      const res = scanWorkflowContent(file, content);
      expect(res.parseIssues, `parse errors in ${file}`).toEqual([]);
      expect(res.findings, `unexpected findings in ${file}`).toEqual([]);
    }
  });

  it("WG001 flags missing top-level permissions and write-all permissions with accurate lines", () => {
    const missing = scanFixture("vulnerable/missing-permissions.yml");
    expect(missing.findings).toHaveLength(1);
    expect(missing.findings[0]).toMatchObject({
      ruleId: "WG001",
      severity: "medium",
      line: 3,
    });

    const writeAll = scanFixture("vulnerable/write-all-permissions.yml");
    const wg001 = writeAll.findings.filter((f) => f.ruleId === "WG001");
    expect(wg001).toHaveLength(1);
    expect(wg001[0]).toMatchObject({
      ruleId: "WG001",
      severity: "critical",
      line: 5,
    });
  });

  it("WG002 flags mutable action tags, branches, reusable workflows, and unpinned docker images", () => {
    const res = scanFixture("vulnerable/unpinned-actions.yml");
    const wg002 = res.findings.filter((f) => f.ruleId === "WG002");
    expect(wg002).toHaveLength(4);

    expect(wg002[0]).toMatchObject({ severity: "high", line: 10 }); // reusable workflow @main
    expect(wg002[1]).toMatchObject({ severity: "medium", line: 15 }); // checkout @v4
    expect(wg002[2]).toMatchObject({ severity: "high", line: 19 }); // setup-node @main
    expect(wg002[3]).toMatchObject({ severity: "high", line: 21 }); // docker://alpine:latest
    expect(wg002[3]?.recommendation).toContain("docker://alpine@sha256:");
  });

  it("WG003 flags pull_request_target combined with PR head checkout", () => {
    const res = scanFixture("vulnerable/unsafe-pr-target.yml");
    const wg003 = res.findings.filter((f) => f.ruleId === "WG003");
    expect(wg003).toHaveLength(1);
    expect(wg003[0]).toMatchObject({
      ruleId: "WG003",
      severity: "critical",
      line: 16,
    });
  });

  it("WG004 flags untrusted expression interpolation in run scripts while allowing env-bound expressions", () => {
    const res = scanFixture("vulnerable/script-injection.yml");
    const wg004 = res.findings.filter((f) => f.ruleId === "WG004");
    expect(wg004).toHaveLength(1);
    expect(wg004[0]).toMatchObject({
      ruleId: "WG004",
      severity: "high",
      line: 15,
    });
    expect(wg004[0]?.recommendation).toContain("env:");
  });

  it("WG005 flags checkout steps without persist-credentials: false unless git write steps follow", () => {
    const res = scanFixture("vulnerable/checkout-credentials.yml");
    const wg005 = res.findings.filter((f) => f.ruleId === "WG005");
    expect(wg005).toHaveLength(1);
    expect(wg005[0]).toMatchObject({
      ruleId: "WG005",
      severity: "medium",
      line: 13,
    });
  });

  it("WG006 flags workflow env secrets, secrets: inherit, multi-step job env, and toJSON(secrets) without printing secret values", () => {
    const res = scanFixture("vulnerable/secret-exposure.yml");
    const wg006 = res.findings.filter((f) => f.ruleId === "WG006");
    expect(wg006).toHaveLength(4);
    expect(wg006.map((f) => f.severity)).toEqual(["high", "high", "medium", "critical"]);
    expect(wg006.map((f) => f.line)).toEqual([9, 14, 19, 27]);
  });

  it("WG001 only flags top-level broad write scopes when at least one job inherits them", () => {
    const allOverridden = `
name: Overridden
on: [push]
permissions:
  contents: write
jobs:
  a:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - run: echo ok
  b:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - run: echo ok
`;
    expect(scanWorkflowContent("overridden.yml", allOverridden).findings).toEqual([]);

    const oneInherits = `
name: Inherited
on: [push]
permissions:
  contents: write
jobs:
  a:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - run: echo ok
  b:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
`;
    const inheritedFindings = scanWorkflowContent("inherited.yml", oneInherits).findings;
    expect(inheritedFindings).toHaveLength(1);
    expect(inheritedFindings[0]?.ruleId).toBe("WG001");
    expect(inheritedFindings[0]?.message).toContain("inherited by 1 of 2 job(s)");
  });

  it("WG002 handles docker registry ports, malformed digests, and includes @ref in job fingerprints", () => {
    const workflow = `
name: Docker edge cases
on: [push]
permissions: {}
jobs:
  reuse:
    uses: org/repo/.github/workflows/ci.yml@main
  build:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: docker://localhost:5000/my-image
      - uses: docker://alpine@sha256:bad
`;
    const res = scanWorkflowContent("docker.yml", workflow);
    const wg002 = res.findings.filter((f) => f.ruleId === "WG002");
    expect(wg002).toHaveLength(3);
    expect(wg002[0]?.fingerprint).toBe("WG002:docker.yml:job:reuse:org/repo/.github/workflows/ci.yml@main");
    expect(wg002[1]?.message).toContain("mutable docker `latest`");
    expect(wg002[1]?.recommendation).toContain("docker://localhost:5000/my-image@sha256:");
    expect(wg002[2]?.severity).toBe("high");
    expect(wg002[2]?.recommendation).toContain("docker://alpine@sha256:<64-char-digest>");
  });

  it("WG003 flags pull_request_target checkout via untrusted with.repository", () => {
    const workflow = `
name: PR fork repo
on: pull_request_target
permissions:
  contents: read
jobs:
  inspect:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
        with:
          repository: \${{ github.event.pull_request.head.repo.full_name }}
          persist-credentials: false
`;
    const wg003 = scanWorkflowContent("pr-repo.yml", workflow).findings.filter((f) => f.ruleId === "WG003");
    expect(wg003).toHaveLength(1);
    expect(wg003[0]?.severity).toBe("critical");
    expect(wg003[0]?.message).toContain("untrusted PR repository");
  });

  it("WG005 treats explicit persist-credentials: true consistently when a later git write step runs", () => {
    const workflow = `
name: Push tag
on: push
permissions:
  contents: write
jobs:
  release:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
        with:
          persist-credentials: true
      - run: git tag v1.0.0 && git push origin v1.0.0
`;
    const wg005 = scanWorkflowContent("push-tag.yml", workflow).findings.filter((f) => f.ruleId === "WG005");
    expect(wg005).toEqual([]);
  });

  it("WG006 flags toJSON(secrets) in step with/run and bracket-notation secret names", () => {
    const workflow = `
name: Secret edge cases
on: push
permissions: {}
env:
  BRACKET_SINGLE: \${{ secrets['API_TOKEN'] }}
  BRACKET_DOUBLE: \${{ secrets["OTHER_TOKEN"] }}
jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
        with:
          persist-credentials: false
          secrets: \${{ toJSON(secrets) }}
      - run: echo '\${{ toJSON(secrets) }}'
`;
    const wg006 = scanWorkflowContent("secrets-edge.yml", workflow).findings.filter((f) => f.ruleId === "WG006");
    expect(wg006).toHaveLength(4);
    expect(wg006.some((f) => f.message.includes("(API_TOKEN)"))).toBe(true);
    expect(wg006.some((f) => f.message.includes("(OTHER_TOKEN)"))).toBe(true);
    expect(wg006.some((f) => f.severity === "critical" && f.message.includes("with.secrets"))).toBe(true);
    expect(wg006.some((f) => f.severity === "critical" && f.message.includes("inside a `run:` script"))).toBe(true);
  });
});
