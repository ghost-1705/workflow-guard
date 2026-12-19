import { appendFileSync } from "node:fs";
import type { Finding, ScanResult, Severity, WorkflowGuardConfig } from "./types.js";

function escapeData(value: string): string {
  return value
    .replace(/%/g, "%25")
    .replace(/\r/g, "%0D")
    .replace(/\n/g, "%0A");
}

function escapeProperty(value: string): string {
  return escapeData(value)
    .replace(/:/g, "%3A")
    .replace(/,/g, "%2C");
}

function annotationLevel(severity: Severity): "error" | "warning" | "notice" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "notice";
}

export function formatAnnotation(finding: Finding): string {
  const level = annotationLevel(finding.severity);
  const props = [
    `file=${escapeProperty(finding.file)}`,
    `line=${finding.line}`,
    `col=${finding.column}`,
    `title=${escapeProperty(`[${finding.ruleId}] ${finding.ruleName} (${finding.severity})`)}`,
  ].join(",");

  const body = `${finding.message} Why it matters: ${finding.whyItMatters} Fix: ${finding.recommendation}`;
  return `::${level} ${props}::${escapeData(body)}`;
}

export function formatJobSummary(result: ScanResult, config: WorkflowGuardConfig): string {
  const counts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  for (const f of result.findings) {
    counts[f.severity] += 1;
  }

  const lines: string[] = [
    "## WorkflowGuard Review Summary",
    "",
    `- **Files scanned:** ${result.scannedFiles.length} (${result.ignoredFiles.length} ignored)`,
    `- **Active findings:** ${result.findings.length} (Critical: ${counts.critical}, High: ${counts.high}, Medium: ${counts.medium}, Low: ${counts.low})`,
    `- **Suppressed (baseline):** ${result.suppressedFindings.length}`,
    `- **Parse errors:** ${result.parseIssues.length}`,
    `- **Failure threshold:** \`${config.severityThreshold}\` -> **${result.shouldFail ? "FAILED" : "PASSED"}**`,
    "",
    "> **Note:** WorkflowGuard checks deterministic static patterns and highlights risky configurations. A passing run does not guarantee a workflow is free of security issues.",
    "",
  ];

  if (result.parseIssues.length > 0) {
    lines.push("### Parse Errors", "");
    lines.push("| File | Line | Error |");
    lines.push("| --- | --- | --- |");
    for (const issue of result.parseIssues) {
      lines.push(`| \`${issue.file}\` | ${issue.line}:${issue.column} | ${issue.message.replace(/\|/g, "\\|")} |`);
    }
    lines.push("");
  }

  if (result.findings.length > 0) {
    lines.push("### Findings", "");
    lines.push("| Severity | Rule | Location | Issue & Safer Alternative |");
    lines.push("| --- | --- | --- | --- |");
    for (const f of result.findings) {
      const safeMsg = f.message.replace(/\|/g, "\\|");
      const safeFix = f.recommendation.replace(/\r?\n/g, " ").replace(/\|/g, "\\|");
      lines.push(
        `| **${f.severity.toUpperCase()}** | \`${f.ruleId}\` | \`${f.file}:${f.line}\` | ${safeMsg}<br>**Fix:** ${safeFix} |`,
      );
    }
    lines.push("");
  } else if (result.parseIssues.length === 0) {
    lines.push("No active findings detected across scanned workflow files.", "");
  }

  return lines.join("\n");
}

export function formatCliReport(result: ScanResult, config: WorkflowGuardConfig): string {
  const lines: string[] = [
    `WorkflowGuard scanned ${result.scannedFiles.length} file(s) (${result.ignoredFiles.length} ignored).`,
  ];

  for (const issue of result.parseIssues) {
    lines.push(`[PARSE ERROR] ${issue.file}:${issue.line}:${issue.column} - ${issue.message}`);
  }

  for (const f of result.findings) {
    lines.push(
      `[${f.severity.toUpperCase()}] ${f.ruleId} ${f.file}:${f.line}:${f.column} - ${f.message}`,
    );
    lines.push(`  Why: ${f.whyItMatters}`);
    lines.push(`  Fix: ${f.recommendation.replace(/\r?\n/g, "\n       ")}`);
    lines.push(`  Fingerprint: ${f.fingerprint}`);
  }

  if (result.suppressedFindings.length > 0) {
    lines.push(`Suppressed ${result.suppressedFindings.length} finding(s) via baseline.`);
  }

  lines.push(
    `Result: ${result.findings.length} active finding(s), highest severity=${result.highestSeverity}, threshold=${config.severityThreshold} -> ${result.shouldFail ? "FAIL" : "PASS"}`,
  );
  return lines.join("\n");
}

export function writeGitHubOutputs(result: ScanResult): void {
  const outputPath = process.env.GITHUB_OUTPUT;
  if (!outputPath) return;
  const payload = [
    `findings-count=${result.findings.length}`,
    `suppressed-count=${result.suppressedFindings.length}`,
    `highest-severity=${result.highestSeverity}`,
    `parse-errors-count=${result.parseIssues.length}`,
  ].join("\n") + "\n";
  appendFileSync(outputPath, payload, "utf8");
}

export function writeGitHubStepSummary(result: ScanResult, config: WorkflowGuardConfig): void {
  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (!summaryPath) return;
  appendFileSync(summaryPath, `${formatJobSummary(result, config)}\n`, "utf8");
}

export function emitReport(
  result: ScanResult,
  config: WorkflowGuardConfig,
  format?: "text" | "github" | "json",
): void {
  const effectiveFormat = format ?? (process.env.GITHUB_ACTIONS === "true" ? "github" : "text");

  if (effectiveFormat === "json") {
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  if (effectiveFormat === "github") {
    for (const issue of result.parseIssues) {
      console.log(
        `::error file=${escapeProperty(issue.file)},line=${issue.line},col=${issue.column},title=Malformed workflow YAML::${escapeData(issue.message)}`,
      );
    }
    for (const finding of result.findings) {
      console.log(formatAnnotation(finding));
    }
    console.log(formatCliReport(result, config));
    writeGitHubStepSummary(result, config);
    writeGitHubOutputs(result);
    return;
  }

  console.log(formatCliReport(result, config));
}
