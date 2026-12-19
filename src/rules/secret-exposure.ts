import type { YAMLMap } from "yaml";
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

const SECRET_EXPR_RE = /\bsecrets(?:\.([a-zA-Z0-9_]+)|\[\s*['"]([a-zA-Z0-9_]+)['"]\s*\])/g;
const TO_JSON_SECRETS_RE = /\btoJSON\s*\(\s*secrets\s*\)/i;

function extractSecretNames(text: string): string[] {
  const names = new Set<string>();
  for (const { expr } of extractExpressions(text)) {
    let match: RegExpExecArray | null;
    SECRET_EXPR_RE.lastIndex = 0;
    while ((match = SECRET_EXPR_RE.exec(expr)) !== null) {
      const name = match[1] ?? match[2];
      if (name) names.add(name);
    }
  }
  return Array.from(names);
}

function hasToJsonSecrets(text: string): boolean {
  return extractExpressions(text).some(({ expr }) => TO_JSON_SECRETS_RE.test(expr));
}

function checkEnvMap(
  context: RuleContext,
  envMap: YAMLMap | null,
  scopeLabel: string,
  severity: Severity,
  whyItMatters: string,
  recommendation: string,
  findings: Finding[],
  fingerprintPrefix: string,
): void {
  for (const envEntry of iterateMap(envMap)) {
    const val = asString(envEntry.value);
    if (!val) continue;

    if (hasToJsonSecrets(val)) {
      const loc = getLocation(envEntry.pair, context.lineCounter);
      findings.push({
        ruleId: "WG006",
        ruleName: "Broad secret exposure",
        severity: "critical",
        file: context.file,
        line: loc.line,
        column: loc.column,
        message: `${scopeLabel} environment variable \`${envEntry.key}\` serializes all secrets via \`toJSON(secrets)\`.`,
        whyItMatters:
          "Passing `toJSON(secrets)` exposes every repository, environment, and organization secret to the environment and any script or third-party action that reads it.",
        recommendation:
          "Pass only the exact required secret names individually (e.g., `${{ secrets.MY_TOKEN }}`) scoped to the single step that needs them.",
        fingerprint: `${fingerprintPrefix}:tojson:${envEntry.key}`,
      });
      continue;
    }

    const secretNames = extractSecretNames(val);
    if (secretNames.length > 0) {
      const loc = getLocation(envEntry.pair, context.lineCounter);
      findings.push({
        ruleId: "WG006",
        ruleName: "Broad secret exposure",
        severity,
        file: context.file,
        line: loc.line,
        column: loc.column,
        message: `${scopeLabel} environment variable \`${envEntry.key}\` exposes secret reference(s) (${secretNames.join(", ")}) beyond a single step.`,
        whyItMatters,
        recommendation,
        fingerprint: `${fingerprintPrefix}:${envEntry.key}:${secretNames.sort().join(",")}`,
      });
    }
  }
}

export const secretExposureRule: Rule = {
  id: "WG006",
  name: "Broad secret exposure",
  description: "Detects secrets passed via `secrets: inherit`, `toJSON(secrets)`, workflow-level `env:`, or multi-step job-level `env:`.",
  defaultSeverity: "medium",
  check(context: RuleContext): Finding[] {
    const findings: Finding[] = [];
    const root = asMap(context.doc.contents);
    if (!root) return findings;

    const triggers = getTriggerNames(root);
    const hasPrTarget = triggers.has("pull_request_target");

    const topEnvMap = asMap(getMapValue(root, "env"));
    checkEnvMap(
      context,
      topEnvMap,
      "Workflow-level",
      "high",
      "Workflow-level `env:` makes secret values readable by every job and every third-party action in the workflow, even steps that do not need them.",
      "Move the secret `env:` entry down to only the individual step that requires it.",
      findings,
      `WG006:${context.file}:workflow-env`,
    );

    const jobsMap = asMap(getMapValue(root, "jobs"));
    for (const job of iterateMap(jobsMap)) {
      const jobMap = asMap(job.value);
      if (!jobMap) continue;

      const secretsPair = getPair(jobMap, "secrets");
      const secretsVal = asString(secretsPair?.value);
      if (secretsPair && secretsVal === "inherit") {
        const loc = getLocation(secretsPair, context.lineCounter);
        findings.push({
          ruleId: "WG006",
          ruleName: this.name,
          severity: "high",
          file: context.file,
          line: loc.line,
          column: loc.column,
          message: `Job '${job.key}' uses \`secrets: inherit\`, forwarding all secrets to the called workflow.`,
          whyItMatters:
            "`secrets: inherit` gives the reusable workflow access to every repository and organization secret, violating least privilege.",
          recommendation:
            "Explicitly list only the required secrets under `secrets:` on the caller job.",
          fingerprint: `WG006:${context.file}:job:${job.key}:secrets-inherit`,
        });
      }

      const steps = iterateSeq(asSeq(getMapValue(jobMap, "steps")));
      const jobEnvMap = asMap(getMapValue(jobMap, "env"));
      if (jobEnvMap && (steps.length > 1 || hasPrTarget)) {
        checkEnvMap(
          context,
          jobEnvMap,
          `Job '${job.key}'`,
          hasPrTarget ? "high" : "medium",
          `Job-level \`env:\` exposes these secrets to all ${steps.length} steps in job '${job.key}', including checkout and third-party actions that do not need them.`,
          "Scope the secret `env:` entry to the specific step that consumes it.",
          findings,
          `WG006:${context.file}:job:${job.key}:job-env`,
        );
      }

      let stepIndex = 0;
      for (const stepNode of steps) {
        stepIndex += 1;
        const stepMap = asMap(stepNode);
        if (!stepMap) continue;
        const stepId =
          asString(getMapValue(stepMap, "id")) ??
          asString(getMapValue(stepMap, "name")) ??
          `step-${stepIndex}`;

        const stepEnvMap = asMap(getMapValue(stepMap, "env"));
        for (const envEntry of iterateMap(stepEnvMap)) {
          const val = asString(envEntry.value);
          if (val && hasToJsonSecrets(val)) {
            const loc = getLocation(envEntry.pair, context.lineCounter);
            findings.push({
              ruleId: "WG006",
              ruleName: this.name,
              severity: "critical",
              file: context.file,
              line: loc.line,
              column: loc.column,
              message: `Job '${job.key}' step '${stepId}' serializes all secrets via \`toJSON(secrets)\` in \`env.${envEntry.key}\`.`,
              whyItMatters:
                "Serializing `secrets` dumps every available secret into the step environment.",
              recommendation:
                "Reference only the exact secret needed (e.g., `${{ secrets.DEPLOY_TOKEN }}`).",
              fingerprint: `WG006:${context.file}:job:${job.key}:${stepId}:tojson:${envEntry.key}`,
            });
          }
        }

        const stepWithMap = asMap(getMapValue(stepMap, "with"));
        for (const withEntry of iterateMap(stepWithMap)) {
          const val = asString(withEntry.value);
          if (val && hasToJsonSecrets(val)) {
            const loc = getLocation(withEntry.pair, context.lineCounter);
            findings.push({
              ruleId: "WG006",
              ruleName: this.name,
              severity: "critical",
              file: context.file,
              line: loc.line,
              column: loc.column,
              message: `Job '${job.key}' step '${stepId}' passes all secrets via \`toJSON(secrets)\` in \`with.${withEntry.key}\`.`,
              whyItMatters:
                "Passing `toJSON(secrets)` into an action input exposes every available secret to that third-party action.",
              recommendation:
                "Pass only the exact secret needed (e.g., `${{ secrets.DEPLOY_TOKEN }}`) via its dedicated input.",
              fingerprint: `WG006:${context.file}:job:${job.key}:${stepId}:with-tojson:${withEntry.key}`,
            });
          }
        }

        const runPair = getPair(stepMap, "run");
        const runVal = asString(runPair?.value);
        if (runPair && runVal && hasToJsonSecrets(runVal)) {
          const loc = getLocation(runPair, context.lineCounter);
          findings.push({
            ruleId: "WG006",
            ruleName: this.name,
            severity: "critical",
            file: context.file,
            line: loc.line,
            column: loc.column,
            message: `Job '${job.key}' step '${stepId}' references \`toJSON(secrets)\` inside a \`run:\` script.`,
            whyItMatters:
              "Interpolating `toJSON(secrets)` into a shell command exposes every secret to the process and risks leaking secrets in logs or child processes.",
            recommendation:
              "Bind only the specific required secret in step `env:` and read it from the environment variable.",
            fingerprint: `WG006:${context.file}:job:${job.key}:${stepId}:run-tojson`,
          });
        }
      }
    }

    return findings;
  },
};
