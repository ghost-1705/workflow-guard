import type { Finding, Rule, RuleContext } from "../types.js";
import {
  asMap,
  asSeq,
  asString,
  getLocation,
  getMapValue,
  getPair,
  getTriggerNames,
  getTriggerNode,
  isCheckoutAction,
  iterateMap,
  iterateSeq,
} from "../yaml-helpers.js";

const UNTRUSTED_PR_REF_PATTERNS = [
  /github\.event\.pull_request\.head\./i,
  /github\.head_ref/i,
  /refs\/pull\//i,
];

function isUntrustedPrRef(refValue: string): boolean {
  return UNTRUSTED_PR_REF_PATTERNS.some((re) => re.test(refValue));
}

export const pullRequestTargetRule: Rule = {
  id: "WG003",
  name: "Unsafe pull_request_target usage",
  description: "Detects `pull_request_target` workflows that check out or execute untrusted pull request code.",
  defaultSeverity: "critical",
  check(context: RuleContext): Finding[] {
    const findings: Finding[] = [];
    const root = asMap(context.doc.contents);
    if (!root) return findings;

    const triggers = getTriggerNames(root);
    if (!triggers.has("pull_request_target")) {
      return findings;
    }

    const triggerNode = getTriggerNode(root, "pull_request_target");
    const jobsMap = asMap(getMapValue(root, "jobs"));

    for (const job of iterateMap(jobsMap)) {
      const jobMap = asMap(job.value);
      if (!jobMap) continue;
      const stepsSeq = asSeq(getMapValue(jobMap, "steps"));
      const steps = iterateSeq(stepsSeq);

      let checkedOutPrHead = false;
      let checkedOutBase = false;
      let hasLocalActionOrRun = false;

      for (const stepNode of steps) {
        const stepMap = asMap(stepNode);
        if (!stepMap) continue;

        const usesPair = getPair(stepMap, "uses");
        const uses = asString(usesPair?.value);
        if (uses && isCheckoutAction(uses)) {
          const withMap = asMap(getMapValue(stepMap, "with"));
          const refPair = getPair(withMap, "ref");
          const refValue = asString(refPair?.value);
          const repoPair = getPair(withMap, "repository");
          const repoValue = asString(repoPair?.value);

          if (refValue && isUntrustedPrRef(refValue)) {
            checkedOutPrHead = true;
            const loc = getLocation(refPair ?? usesPair, context.lineCounter);
            findings.push({
              ruleId: "WG003",
              ruleName: this.name,
              severity: "critical",
              file: context.file,
              line: loc.line,
              column: loc.column,
              message: `Job '${job.key}' triggers on \`pull_request_target\` and checks out untrusted PR head ref (\`${refValue}\`).`,
              whyItMatters:
                "`pull_request_target` executes with write-capable repository permissions and access to secrets. Checking out and running fork PR code lets an attacker run arbitrary code to steal secrets or push malicious changes.",
              recommendation:
                "Split the workflow: run unprivileged PR build/test steps under `pull_request` (which has read-only token and no secrets), and use a separate `workflow_run` workflow if you need privileged actions on artifacts.",
              fingerprint: `WG003:${context.file}:job:${job.key}:pr-head-checkout`,
            });
          } else if (repoValue && isUntrustedPrRef(repoValue)) {
            checkedOutPrHead = true;
            const loc = getLocation(repoPair ?? usesPair, context.lineCounter);
            findings.push({
              ruleId: "WG003",
              ruleName: this.name,
              severity: "critical",
              file: context.file,
              line: loc.line,
              column: loc.column,
              message: `Job '${job.key}' triggers on \`pull_request_target\` and checks out untrusted PR repository (\`${repoValue}\`).`,
              whyItMatters:
                "`pull_request_target` executes with write-capable repository permissions and access to secrets. Checking out code from a fork PR repository lets an attacker run arbitrary code to steal secrets or push malicious changes.",
              recommendation:
                "Split the workflow: run unprivileged PR build/test steps under `pull_request` (which has read-only token and no secrets), and use a separate `workflow_run` workflow if you need privileged actions on artifacts.",
              fingerprint: `WG003:${context.file}:job:${job.key}:pr-head-repository-checkout`,
            });
          } else {
            checkedOutBase = true;
          }
        }

        if (getPair(stepMap, "run") || (uses && (uses.startsWith("./") || uses.startsWith(".\\")))) {
          hasLocalActionOrRun = true;
        }
      }

      if (!checkedOutPrHead && checkedOutBase && hasLocalActionOrRun) {
        const loc = getLocation(triggerNode ?? job.pair, context.lineCounter);
        findings.push({
          ruleId: "WG003",
          ruleName: this.name,
          severity: "high",
          file: context.file,
          line: loc.line,
          column: loc.column,
          message: `Job '${job.key}' combines \`pull_request_target\` with repository checkout and \`run\` or local action execution.`,
          whyItMatters:
            "Even without an explicit `ref:` parameter, scripts or build tools in a `pull_request_target` job can inadvertently fetch, apply, or execute untrusted PR changes in a privileged context.",
          recommendation:
            "Prefer `pull_request` instead of `pull_request_target` whenever code is checked out or executed; reserve `pull_request_target` strictly for metadata-only actions (such as labeling) without checking out PR code.",
          fingerprint: `WG003:${context.file}:job:${job.key}:prt-checkout-and-run`,
        });
      }
    }

    return findings;
  },
};
