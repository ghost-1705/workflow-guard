import { existsSync, lstatSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { LineCounter, parseDocument } from "yaml";
import { applyBaseline, loadBaseline } from "./baseline.js";
import { ALL_RULES } from "./rules/index.js";
import {
  SEVERITY_ORDER,
  type Finding,
  type ParseIssue,
  type ScanResult,
  type Severity,
  type WorkflowGuardConfig,
} from "./types.js";

function toPosixPath(p: string): string {
  return p.replace(/\\/g, "/");
}

function globToRegex(pattern: string): RegExp {
  const normalized = toPosixPath(pattern).replace(/^\.\//, "");
  const escaped = normalized
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*/g, "__DOUBLE_STAR__")
    .replace(/\*/g, "[^/]*")
    .replace(/__DOUBLE_STAR__/g, ".*")
    .replace(/\?/g, "[^/]");
  return new RegExp(`^${escaped}$`, "i");
}

export function isIgnoredPath(relPath: string, baseName: string, ignorePatterns: string[]): boolean {
  const normalizedRel = toPosixPath(relPath).replace(/^\.\//, "");
  for (const rawPattern of ignorePatterns) {
    const pattern = toPosixPath(rawPattern.trim()).replace(/^\.\//, "");
    if (!pattern) continue;
    const regex = globToRegex(pattern);
    if (regex.test(normalizedRel) || regex.test(baseName)) {
      return true;
    }
  }
  return false;
}

export function computeHighestSeverity(findings: Finding[]): Severity | "none" {
  let highest: Severity | "none" = "none";
  let highestRank = 0;
  for (const f of findings) {
    const rank = SEVERITY_ORDER[f.severity];
    if (rank > highestRank) {
      highestRank = rank;
      highest = f.severity;
    }
  }
  return highest;
}

export function meetsThreshold(
  findings: Finding[],
  threshold: WorkflowGuardConfig["severityThreshold"],
): boolean {
  if (threshold === "none") return false;
  const minRank = SEVERITY_ORDER[threshold];
  return findings.some((f) => SEVERITY_ORDER[f.severity] >= minRank);
}

export function scanWorkflowContent(
  fileDisplayPath: string,
  rawContent: string,
  disabledRules: string[] = [],
): { findings: Finding[]; parseIssues: ParseIssue[] } {
  const lineCounter = new LineCounter();
  const doc = parseDocument(rawContent, {
    lineCounter,
    prettyErrors: false,
    strict: false,
  });

  if (doc.errors.length > 0) {
    const parseIssues: ParseIssue[] = doc.errors.map((err) => {
      const offset = err.pos?.[0] ?? 0;
      const pos = lineCounter.linePos(offset);
      return {
        file: toPosixPath(fileDisplayPath),
        line: pos.line,
        column: pos.col,
        message: err.message.split("\n")[0] ?? "Malformed YAML",
      };
    });
    return { findings: [], parseIssues };
  }

  const disabled = new Set(disabledRules.map((r) => r.toUpperCase()));
  const findings: Finding[] = [];
  for (const rule of ALL_RULES) {
    if (disabled.has(rule.id.toUpperCase())) continue;
    const ruleFindings = rule.check({
      file: toPosixPath(fileDisplayPath),
      rawContent,
      doc,
      lineCounter,
    });
    findings.push(...ruleFindings);
  }

  return { findings, parseIssues: [] };
}

export function scanWorkflows(cwd: string, config: WorkflowGuardConfig): ScanResult {
  const resolvedWorkflowsDir = path.resolve(cwd, config.workflowsPath);
  const scannedFiles: string[] = [];
  const ignoredFiles: string[] = [];
  const parseIssues: ParseIssue[] = [];
  const allFindings: Finding[] = [];

  if (!existsSync(resolvedWorkflowsDir)) {
    return {
      scannedFiles,
      ignoredFiles,
      parseIssues,
      findings: [],
      suppressedFindings: [],
      highestSeverity: "none",
      shouldFail: false,
    };
  }

  const dirStat = lstatSync(resolvedWorkflowsDir);
  if (!dirStat.isDirectory() || dirStat.isSymbolicLink()) {
    return {
      scannedFiles,
      ignoredFiles,
      parseIssues,
      findings: [],
      suppressedFindings: [],
      highestSeverity: "none",
      shouldFail: false,
    };
  }

  const entries = readdirSync(resolvedWorkflowsDir, { withFileTypes: true })
    .slice()
    .sort((a, b) => a.name.localeCompare(b.name));

  for (const entry of entries) {
    // Never follow symlinks when scanning untrusted repositories.
    if (!entry.isFile() || entry.isSymbolicLink()) {
      continue;
    }

    const ext = path.extname(entry.name).toLowerCase();
    if (ext !== ".yml" && ext !== ".yaml") {
      continue;
    }

    const fullPath = path.join(resolvedWorkflowsDir, entry.name);
    const relPath = toPosixPath(path.relative(cwd, fullPath));

    if (isIgnoredPath(relPath, entry.name, config.ignorePaths)) {
      ignoredFiles.push(relPath);
      continue;
    }

    scannedFiles.push(relPath);
    const rawContent = readFileSync(fullPath, "utf8");
    const { findings, parseIssues: fileParseIssues } = scanWorkflowContent(
      relPath,
      rawContent,
      config.disabledRules,
    );

    parseIssues.push(...fileParseIssues);
    allFindings.push(...findings);
  }

  allFindings.sort((a, b) => {
    const fileCmp = a.file.localeCompare(b.file);
    if (fileCmp !== 0) return fileCmp;
    if (a.line !== b.line) return a.line - b.line;
    if (a.column !== b.column) return a.column - b.column;
    return a.ruleId.localeCompare(b.ruleId);
  });

  const baseline = loadBaseline(cwd, config.baselineFile);
  const { active, suppressed } = applyBaseline(allFindings, baseline);

  const highestSeverity = computeHighestSeverity(active);
  const thresholdMet = meetsThreshold(active, config.severityThreshold);
  const parseFailed = config.failOnParseError && parseIssues.length > 0;

  return {
    scannedFiles,
    ignoredFiles,
    parseIssues,
    findings: active,
    suppressedFindings: suppressed,
    highestSeverity,
    shouldFail: thresholdMet || parseFailed,
  };
}
