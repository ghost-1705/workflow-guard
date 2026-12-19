import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { applyBaseline, loadBaseline } from "../src/baseline.js";
import { loadConfig, parseCliArgs } from "../src/config.js";
import { run } from "../src/index.js";
import { formatAnnotation, formatJobSummary } from "../src/reporter.js";
import { scanWorkflows } from "../src/scanner.js";
import type { WorkflowGuardConfig } from "../src/types.js";

const tempDirs: string[] = [];

function makeTempRepo(): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), "workflowguard-test-"));
  tempDirs.push(dir);
  mkdirSync(path.join(dir, ".github", "workflows"), { recursive: true });
  return dir;
}

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe("Scanner, configuration, baseline, thresholds, and reporting", () => {
  it("reports parse issues on malformed YAML and respects failOnParseError", () => {
    const repo = makeTempRepo();
    const brokenSrc = readFileSync(
      path.resolve(process.cwd(), "test", "fixtures", "malformed", "broken.yml"),
      "utf8",
    );
    writeFileSync(path.join(repo, ".github", "workflows", "broken.yml"), brokenSrc);

    const baseCfg: WorkflowGuardConfig = {
      workflowsPath: ".github/workflows",
      severityThreshold: "high",
      configFile: ".github/workflowguard.json",
      baselineFile: ".github/workflowguard-baseline.json",
      ignorePaths: [],
      disabledRules: [],
      failOnParseError: true,
    };

    const failResult = scanWorkflows(repo, baseCfg);
    expect(failResult.parseIssues.length).toBeGreaterThanOrEqual(1);
    expect(failResult.shouldFail).toBe(true);

    const warnResult = scanWorkflows(repo, { ...baseCfg, failOnParseError: false });
    expect(warnResult.parseIssues.length).toBeGreaterThanOrEqual(1);
    expect(warnResult.shouldFail).toBe(false);
  });

  it("skips ignored files and non-YAML files", () => {
    const repo = makeTempRepo();
    const vuln = readFileSync(
      path.resolve(process.cwd(), "test", "fixtures", "vulnerable", "write-all-permissions.yml"),
      "utf8",
    );
    const safe = readFileSync(
      path.resolve(process.cwd(), "examples", "safe-workflows", "ci-pinned.yml"),
      "utf8",
    );

    writeFileSync(path.join(repo, ".github", "workflows", "ignored-legacy.yml"), vuln);
    writeFileSync(path.join(repo, ".github", "workflows", "clean.yaml"), safe);
    writeFileSync(path.join(repo, ".github", "workflows", "README.txt"), "not yaml");

    const result = scanWorkflows(repo, {
      workflowsPath: ".github/workflows",
      severityThreshold: "low",
      configFile: ".github/workflowguard.json",
      baselineFile: ".github/workflowguard-baseline.json",
      ignorePaths: ["ignored-*.yml"],
      disabledRules: [],
      failOnParseError: true,
    });

    expect(result.scannedFiles).toEqual([".github/workflows/clean.yaml"]);
    expect(result.ignoredFiles).toEqual([".github/workflows/ignored-legacy.yml"]);
    expect(result.findings).toEqual([]);
    expect(result.shouldFail).toBe(false);
  });

  it("loads config precedence from file, env inputs, and CLI flags, and rejects invalid thresholds", () => {
    const repo = makeTempRepo();
    writeFileSync(
      path.join(repo, ".github", "workflowguard.json"),
      JSON.stringify({
        severityThreshold: "medium",
        ignorePaths: ["draft.yml"],
        failOnParseError: false,
      }),
    );

    vi.stubEnv("INPUT_SEVERITY-THRESHOLD", "critical");
    const cli = parseCliArgs(["--ignore", "extra.yml", "--severity-threshold", "low"]);
    const cfg = loadConfig(repo, cli);

    expect(cfg.severityThreshold).toBe("low");
    expect(cfg.ignorePaths).toEqual(["draft.yml", "extra.yml"]);
    expect(cfg.failOnParseError).toBe(false);

    expect(() =>
      loadConfig(repo, { severityThreshold: "extreme" }),
    ).toThrow(/Invalid severity threshold/);
  });

  it("suppresses matching active baseline entries and ignores expired entries", () => {
    const repo = makeTempRepo();
    const vuln = readFileSync(
      path.resolve(process.cwd(), "test", "fixtures", "vulnerable", "unpinned-actions.yml"),
      "utf8",
    );
    writeFileSync(path.join(repo, ".github", "workflows", "unpinned.yml"), vuln);

    writeFileSync(
      path.join(repo, ".github", "workflowguard-baseline.json"),
      JSON.stringify({
        entries: [
          {
            ruleId: "WG002",
            file: ".github/workflows/unpinned.yml",
            fingerprint: "WG002:.github/workflows/unpinned.yml:job:build:actions/checkout@v4",
            reason: "Accepted temporarily",
            expires: "2099-01-01",
          },
          {
            ruleId: "WG002",
            file: ".github/workflows/unpinned.yml",
            fingerprint: "WG002:.github/workflows/unpinned.yml:job:build:actions/setup-node@main",
            reason: "Expired acceptance",
            expires: "2020-01-01",
          },
        ],
      }),
    );

    const cfg = loadConfig(repo, { severityThreshold: "high" });
    const result = scanWorkflows(repo, cfg);
    expect(result.suppressedFindings).toHaveLength(1);
    expect(result.findings.some((f) => f.fingerprint.endsWith("actions/checkout@v4"))).toBe(false);
    expect(result.findings.some((f) => f.fingerprint.endsWith("actions/setup-node@main"))).toBe(true);

    const baseline = loadBaseline(repo, cfg.baselineFile);
    const futureCheck = applyBaseline(result.findings, baseline, new Date("2026-06-01T00:00:00Z"));
    expect(futureCheck.suppressed).toHaveLength(0);
  });

  it("exits nonzero only when configured severity threshold is met or exceeded", () => {
    const repo = makeTempRepo();
    const missingPerms = readFileSync(
      path.resolve(process.cwd(), "test", "fixtures", "vulnerable", "missing-permissions.yml"),
      "utf8",
    );
    writeFileSync(path.join(repo, ".github", "workflows", "medium-only.yml"), missingPerms);

    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});

    expect(run(["--severity-threshold", "high"], repo)).toBe(0);
    expect(run(["--severity-threshold", "medium"], repo)).toBe(1);
    expect(run(["--severity-threshold", "none"], repo)).toBe(0);

    expect(logSpy).toHaveBeenCalled();
  });

  it("formats GitHub annotations, job summary, and writes GITHUB_STEP_SUMMARY / GITHUB_OUTPUT", () => {
    const repo = makeTempRepo();
    const summaryFile = path.join(repo, "summary.md");
    const outputFile = path.join(repo, "output.txt");
    writeFileSync(summaryFile, "");
    writeFileSync(outputFile, "");

    const vuln = readFileSync(
      path.resolve(process.cwd(), "test", "fixtures", "vulnerable", "unsafe-pr-target.yml"),
      "utf8",
    );
    writeFileSync(path.join(repo, ".github", "workflows", "pr.yml"), vuln);

    vi.stubEnv("GITHUB_ACTIONS", "true");
    vi.stubEnv("GITHUB_STEP_SUMMARY", summaryFile);
    vi.stubEnv("GITHUB_OUTPUT", outputFile);
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});

    const exitCode = run(["--severity-threshold", "high"], repo);
    expect(exitCode).toBe(1);

    const logged = logSpy.mock.calls.map((c) => String(c[0])).join("\n");
    expect(logged).toContain("::error file=.github/workflows/pr.yml,line=16");

    const summary = readFileSync(summaryFile, "utf8");
    expect(summary).toContain("## WorkflowGuard Review Summary");
    expect(summary).toContain("does not guarantee a workflow is free of security issues");
    expect(summary).toContain("WG003");

    const outputs = readFileSync(outputFile, "utf8");
    expect(outputs).toContain("highest-severity=critical");
    expect(outputs).toContain("parse-errors-count=0");

    // Verify formatAnnotation and formatJobSummary helpers directly too
    const cfg = loadConfig(repo);
    const res = scanWorkflows(repo, cfg);
    expect(formatAnnotation(res.findings[0]!)).toMatch(/^::error /);
    expect(formatJobSummary(res, cfg)).toContain("| **CRITICAL** | `WG003` |");
  });

  it("rejects missing flag values and unexpected positional arguments", () => {
    expect(() => parseCliArgs(["--workflows-path"])).toThrow(/Missing value for CLI flag '--workflows-path'/);
    expect(() => parseCliArgs(["--workflows-path", "--severity-threshold", "high"])).toThrow(
      /Missing value for CLI flag '--workflows-path'/,
    );
    expect(() => parseCliArgs(["unexpected-arg"])).toThrow(/Unexpected positional argument 'unexpected-arg'/);
  });

  it("rejects malformed baseline expires dates", () => {
    const repo = makeTempRepo();
    writeFileSync(
      path.join(repo, ".github", "workflowguard-baseline.json"),
      JSON.stringify({
        entries: [
          {
            ruleId: "WG001",
            file: ".github/workflows/ci.yml",
            expires: "2026-02-30",
          },
        ],
      }),
    );
    expect(() => loadBaseline(repo, ".github/workflowguard-baseline.json")).toThrow(
      /Invalid baseline 'expires' date '2026-02-30'/,
    );
  });

  it("supports disabledRules, --format json without writing GH env files, and detects duplicate YAML keys", () => {
    const repo = makeTempRepo();
    const summaryFile = path.join(repo, "summary.md");
    const outputFile = path.join(repo, "output.txt");
    writeFileSync(summaryFile, "");
    writeFileSync(outputFile, "");

    const missingPerms = readFileSync(
      path.resolve(process.cwd(), "test", "fixtures", "vulnerable", "missing-permissions.yml"),
      "utf8",
    );
    writeFileSync(path.join(repo, ".github", "workflows", "missing.yml"), missingPerms);
    writeFileSync(
      path.join(repo, ".github", "workflows", "dup.yml"),
      "name: Dup\non: push\npermissions: {}\npermissions:\n  contents: read\n",
    );
    writeFileSync(
      path.join(repo, ".github", "workflowguard.json"),
      JSON.stringify({ disabledRules: ["WG001"] }),
    );

    vi.stubEnv("GITHUB_ACTIONS", "true");
    vi.stubEnv("GITHUB_STEP_SUMMARY", summaryFile);
    vi.stubEnv("GITHUB_OUTPUT", outputFile);
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});

    const exitCode = run(["--format", "json", "--no-fail-on-parse-error"], repo);
    expect(exitCode).toBe(0);

    const parsed = JSON.parse(String(logSpy.mock.calls[0]?.[0])) as {
      findings: unknown[];
      parseIssues: Array<{ file: string; message: string }>;
      shouldFail: boolean;
    };
    expect(parsed.findings).toEqual([]);
    expect(parsed.parseIssues).toHaveLength(1);
    expect(parsed.parseIssues[0]?.file).toBe(".github/workflows/dup.yml");
    expect(parsed.parseIssues[0]?.message).toMatch(/unique/i);
    expect(parsed.shouldFail).toBe(false);
    expect(readFileSync(summaryFile, "utf8")).toBe("");
    expect(readFileSync(outputFile, "utf8")).toBe("");
  });
});
