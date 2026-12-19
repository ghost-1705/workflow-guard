import type { Finding, Rule, RuleContext, Severity } from "../types.js";
import {
  asBoolean,
  asMap,
  asSeq,
  asString,
  getLocation,
  getMapValue,
  getPair,
  getTriggerNames,
  isCheckoutAction,
  iterateMap,
  iterateSeq,
} from "../yaml-helpers.js";

const GIT_WRITE_COMMAND_RE = /\bgit\s+(push|commit|tag|remote\s+set-url)\b|\bgh\s+(release|pr\s+create|pr\s+merge)\b/i;

export const checkoutCredentialsRule: Rule = {
  id: "WG005",
  name: "Checkout step persists credentials unnecessarily",
  description: "Detects `actions/checkout` steps that leave the `GITHUB_TOKEN` persisted in `.git/config` when no git write step uses it.",
  defaultSeverity: "low",
  check(context: RuleContext): Finding[] {
    const findings: Finding[] = [];
    const root = asMap(context.doc.contents);
    if (!root) return findings;

    const triggers = getTriggerNames(root);
    const hasPrivilegedTrigger = triggers.has("pull_request_target") || triggers.has("workflow_run");

    const jobsMap = asMap(getMapValue(root, "jobs"));
    for (const job of iterateMap(jobsMap)) {
      const jobMap = asMap(job.value);
      if (!jobMap) continue;

      const steps = iterateSeq(asSeq(getMapValue(jobMap, "steps")));

      for (let i = 0; i < steps.length; i += 1) {
        const stepMap = asMap(steps[i]);
        if (!stepMap) continue;
        const usesPair = getPair(stepMap, "uses");
        const uses = asString(usesPair?.value);
        if (!usesPair || !uses || !isCheckoutAction(uses)) continue;

        const withMap = asMap(getMapValue(stepMap, "with"));
        const persistPair = getPair(withMap, "persist-credentials");
        const persistBool = asBoolean(persistPair?.value);

        if (persistBool === false) {
          continue;
        }

        const remainingSteps = steps.slice(i + 1);
        const needsGitPush = remainingSteps.some((laterStep) => {
          const laterMap = asMap(laterStep);
          const runText = asString(getMapValue(laterMap, "run")) ?? "";
          return GIT_WRITE_COMMAND_RE.test(runText);
        });

        if (needsGitPush) {
          continue;
        }

        const hasLaterThirdPartyAction = remainingSteps.some((laterStep) => {
          const laterMap = asMap(laterStep);
          const laterUses = asString(getMapValue(laterMap, "uses"));
          return Boolean(laterUses && !laterUses.startsWith("./") && !laterUses.startsWith(".\\"));
        });

        const severity: Severity =
          hasPrivilegedTrigger || hasLaterThirdPartyAction ? "medium" : "low";

        const stepId =
          asString(getMapValue(stepMap, "id")) ??
          asString(getMapValue(stepMap, "name")) ??
          `step-${i + 1}`;
        const loc = getLocation(persistPair ?? usesPair, context.lineCounter);

        findings.push({
          ruleId: "WG005",
          ruleName: this.name,
          severity,
          file: context.file,
          line: loc.line,
          column: loc.column,
          message: `Job '${job.key}' step '${stepId}' uses \`${uses}\` without \`persist-credentials: false\`.`,
          whyItMatters:
            "By default, `actions/checkout` writes the job's `GITHUB_TOKEN` into `.git/config` on disk, allowing any subsequent script or third-party action in the job to read and reuse it.",
          recommendation:
            "Add `with: { persist-credentials: false }` to the checkout step unless a later step pushes commits or tags.",
          fingerprint: `WG005:${context.file}:job:${job.key}:${stepId}`,
        });
      }
    }

    return findings;
  },
};
