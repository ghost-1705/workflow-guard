import type { LineCounter, Scalar } from "yaml";
import type { Finding, Rule, RuleContext, Severity } from "../types.js";
import {
  asMap,
  asSeq,
  asString,
  extractExpressions,
  getLocation,
  getMapValue,
  getPair,
  getTriggerNames,
  iterateMap,
  iterateSeq,
} from "../yaml-helpers.js";

interface UntrustedFieldMatch {
  field: string;
  baseSeverity: Severity;
}

const UNTRUSTED_EXPRESSION_PATTERNS: Array<{ pattern: RegExp; label: string; severity: Severity }> = [
  { pattern: /\bgithub\.event\.pull_request\.title\b/i, label: "github.event.pull_request.title", severity: "high" },
  { pattern: /\bgithub\.event\.pull_request\.body\b/i, label: "github.event.pull_request.body", severity: "high" },
  { pattern: /\bgithub\.event\.pull_request\.head\.ref\b/i, label: "github.event.pull_request.head.ref", severity: "high" },
  { pattern: /\bgithub\.event\.pull_request\.head\.label\b/i, label: "github.event.pull_request.head.label", severity: "high" },
  { pattern: /\bgithub\.event\.pull_request\.head\.repo\.default_branch\b/i, label: "github.event.pull_request.head.repo.default_branch", severity: "high" },
  { pattern: /\bgithub\.event\.pull_request\.head\.repo\.full_name\b/i, label: "github.event.pull_request.head.repo.full_name", severity: "high" },
  { pattern: /\bgithub\.event\.pull_request\.user\.login\b/i, label: "github.event.pull_request.user.login", severity: "medium" },
  { pattern: /\bgithub\.head_ref\b/i, label: "github.head_ref", severity: "high" },
  { pattern: /\bgithub\.event\.issue\.title\b/i, label: "github.event.issue.title", severity: "high" },
  { pattern: /\bgithub\.event\.issue\.body\b/i, label: "github.event.issue.body", severity: "high" },
  { pattern: /\bgithub\.event\.comment\.body\b/i, label: "github.event.comment.body", severity: "high" },
  { pattern: /\bgithub\.event\.review\.body\b/i, label: "github.event.review.body", severity: "high" },
  { pattern: /\bgithub\.event\.review_comment\.body\b/i, label: "github.event.review_comment.body", severity: "high" },
  { pattern: /\bgithub\.event\.discussion\.title\b/i, label: "github.event.discussion.title", severity: "high" },
  { pattern: /\bgithub\.event\.discussion\.body\b/i, label: "github.event.discussion.body", severity: "high" },
  { pattern: /\bgithub\.event\.head_commit\.message\b/i, label: "github.event.head_commit.message", severity: "high" },
  { pattern: /\bgithub\.event\.head_commit\.author\.(name|email)\b/i, label: "github.event.head_commit.author", severity: "high" },
  { pattern: /\bgithub\.event\.commits\[[^\]]*\]\.message\b/i, label: "github.event.commits[*].message", severity: "high" },
  { pattern: /\bgithub\.event\.commits\[[^\]]*\]\.author\.(name|email)\b/i, label: "github.event.commits[*].author", severity: "high" },
  { pattern: /\bgithub\.event\.pages\[[^\]]*\]\.page_name\b/i, label: "github.event.pages[*].page_name", severity: "high" },
  { pattern: /\bgithub\.event\.workflow_run\.head_branch\b/i, label: "github.event.workflow_run.head_branch", severity: "high" },
  { pattern: /\bgithub\.event\.workflow_run\.head_commit\.message\b/i, label: "github.event.workflow_run.head_commit.message", severity: "high" },
  { pattern: /\b(github\.event\.)?inputs\.[a-zA-Z0-9_-]+\b/i, label: "workflow input", severity: "medium" },
];

function matchUntrustedFields(expr: string): UntrustedFieldMatch[] {
  const matches: UntrustedFieldMatch[] = [];
  for (const entry of UNTRUSTED_EXPRESSION_PATTERNS) {
    if (entry.pattern.test(expr)) {
      matches.push({ field: entry.label, baseSeverity: entry.severity });
    }
  }
  return matches;
}

function getScalarExpressionLocation(
  scalar: Scalar,
  exprIndex: number,
  lineCounter: LineCounter,
): { line: number; column: number } {
  const baseLoc = getLocation(scalar, lineCounter);
  const rawValue = typeof scalar.value === "string" ? scalar.value : "";
  const prefix = rawValue.slice(0, exprIndex);
  const newlineCount = (prefix.match(/\n/g) ?? []).length;

  // Block scalars (`|` / `>`) begin content on the line following the `run: |` header.
  const isBlockScalar = scalar.type === "BLOCK_LITERAL" || scalar.type === "BLOCK_FOLDED";
  const lineOffset = isBlockScalar ? newlineCount + 1 : newlineCount;
  return {
    line: baseLoc.line + lineOffset,
    column: baseLoc.column,
  };
}

export const scriptInjectionRule: Rule = {
  id: "WG004",
  name: "Untrusted expression interpolated in run script",
  description: "Detects attacker-controlled GitHub context expressions interpolated directly into shell `run:` commands.",
  defaultSeverity: "high",
  check(context: RuleContext): Finding[] {
    const findings: Finding[] = [];
    const root = asMap(context.doc.contents);
    if (!root) return findings;

    const triggers = getTriggerNames(root);
    const privilegedTrigger = triggers.has("pull_request_target") || triggers.has("issue_comment") || triggers.has("workflow_run");

    const jobsMap = asMap(getMapValue(root, "jobs"));
    for (const job of iterateMap(jobsMap)) {
      const jobMap = asMap(job.value);
      if (!jobMap) continue;
      const stepsSeq = asSeq(getMapValue(jobMap, "steps"));
      let stepIndex = 0;

      for (const stepNode of iterateSeq(stepsSeq)) {
        stepIndex += 1;
        const stepMap = asMap(stepNode);
        if (!stepMap) continue;
        const runPair = getPair(stepMap, "run");
        if (!runPair) continue;

        const runValue = asString(runPair.value);
        if (!runValue) continue;

        const stepId = asString(getMapValue(stepMap, "id")) ?? asString(getMapValue(stepMap, "name")) ?? `step-${stepIndex}`;
        const expressions = extractExpressions(runValue);

        for (const exprItem of expressions) {
          const matches = matchUntrustedFields(exprItem.expr);
          if (matches.length === 0) continue;

          const scalarNode = runPair.value as Scalar;
          const loc = getScalarExpressionLocation(scalarNode, exprItem.index, context.lineCounter);

          for (const match of matches) {
            const severity: Severity =
              privilegedTrigger && match.baseSeverity === "high" ? "critical" : match.baseSeverity;
            const envName = "UNTRUSTED_INPUT";

            findings.push({
              ruleId: "WG004",
              ruleName: this.name,
              severity,
              file: context.file,
              line: loc.line,
              column: loc.column,
              message: `Job '${job.key}' step '${stepId}' interpolates \`${exprItem.raw}\` directly into a \`run:\` script.`,
              whyItMatters:
                "GitHub Actions expands `${{ ... }}` before the shell parses the command. An attacker who controls the PR title, branch name, comment, or commit message can break out of quotes and inject arbitrary shell commands.",
              recommendation:
                `Assign the expression to a step environment variable and quote it in shell:\n\`\`\`yaml\nenv:\n  ${envName}: ${exprItem.raw}\nrun: |\n  printf '%s\\n' "$${envName}"\n\`\`\``,
              fingerprint: `WG004:${context.file}:job:${job.key}:${stepId}:${match.field}`,
            });
          }
        }
      }
    }

    return findings;
  },
};
