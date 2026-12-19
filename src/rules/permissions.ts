import type { Finding, Rule, RuleContext, Severity } from "../types.js";
import { asMap, asString, getLocation, getMapValue, getPair, iterateMap } from "../yaml-helpers.js";

const WRITE_SENSITIVE_SCOPES = new Set([
  "actions",
  "checks",
  "contents",
  "deployments",
  "id-token",
  "packages",
  "pages",
  "security-events",
  "statuses",
]);

function countWriteScopes(permMap: ReturnType<typeof asMap>): string[] {
  const writes: string[] = [];
  for (const entry of iterateMap(permMap)) {
    if (asString(entry.value) === "write") {
      writes.push(entry.key);
    }
  }
  return writes;
}

function makeFinding(
  context: RuleContext,
  line: number,
  column: number,
  severity: Severity,
  message: string,
  whyItMatters: string,
  recommendation: string,
  fingerprint: string,
): Finding {
  return {
    ruleId: "WG001",
    ruleName: "Broad or missing permissions",
    severity,
    file: context.file,
    line,
    column,
    message,
    whyItMatters,
    recommendation,
    fingerprint,
  };
}

export const permissionsRule: Rule = {
  id: "WG001",
  name: "Broad or missing permissions",
  description: "Checks that workflows and jobs declare least-privilege GITHUB_TOKEN permissions.",
  defaultSeverity: "medium",
  check(context: RuleContext): Finding[] {
    const findings: Finding[] = [];
    const root = asMap(context.doc.contents);
    if (!root) return findings;

    const jobsMap = asMap(getMapValue(root, "jobs"));
    const jobEntries = iterateMap(jobsMap);

    const topPermPair = getPair(root, "permissions");
    const topPermValue = topPermPair?.value;

    if (!topPermPair) {
      const jobsWithoutPerms = jobEntries.filter((job) => {
        const jobMap = asMap(job.value);
        return jobMap && !getPair(jobMap, "permissions");
      });

      if (jobEntries.length === 0 || jobsWithoutPerms.length > 0) {
        const anchor = getPair(root, "on") ?? getPair(root, "jobs") ?? root;
        const loc = getLocation(anchor, context.lineCounter);
        findings.push(
          makeFinding(
            context,
            loc.line,
            loc.column,
            "medium",
            "Workflow does not declare top-level `permissions`; jobs without explicit permissions inherit the repository default `GITHUB_TOKEN` permissions.",
            "Depending on repository settings, default `GITHUB_TOKEN` permissions can grant broad read/write access across contents, packages, and pull requests to every step and third-party action.",
            "Set `permissions: {}` (or `permissions: { contents: read }`) at the workflow level and grant only the minimum required scopes per job.",
            `WG001:${context.file}:missing-top-permissions`,
          ),
        );
      }
    } else {
      const scalarPerm = asString(topPermValue);
      if (scalarPerm === "write-all") {
        const loc = getLocation(topPermPair, context.lineCounter);
        findings.push(
          makeFinding(
            context,
            loc.line,
            loc.column,
            "critical",
            "Workflow sets `permissions: write-all`, granting unrestricted write access for `GITHUB_TOKEN`.",
            "Any compromised dependency, step, or third-party action in this workflow can push commits, modify releases, write packages, or alter workflow runs.",
            "Replace `write-all` with `permissions: {}` at the top level and grant specific `write` scopes only on the individual jobs that require them.",
            `WG001:${context.file}:top-write-all`,
          ),
        );
      } else {
        const topPermMap = asMap(topPermValue);
        const writes = countWriteScopes(topPermMap);
        const sensitiveWrites = writes.filter((s) => WRITE_SENSITIVE_SCOPES.has(s));
        const inheritingJobs = jobEntries.filter((job) => {
          const jobMap = asMap(job.value);
          return jobMap && !getPair(jobMap, "permissions");
        });
        const propagatesBroadly =
          (writes.length >= 3 && inheritingJobs.length > 0) ||
          (jobEntries.length > 1 && sensitiveWrites.length >= 1 && inheritingJobs.length > 0);
        if (propagatesBroadly) {
          const loc = getLocation(topPermPair, context.lineCounter);
          findings.push(
            makeFinding(
              context,
              loc.line,
              loc.column,
              "medium",
              `Workflow-level \`permissions\` grants broad write access (${writes.join(", ")}) inherited by ${inheritingJobs.length} of ${jobEntries.length} job(s).`,
              "Workflow-level write scopes propagate to every job that does not override `permissions`, violating least privilege.",
              "Restrict workflow-level permissions to `contents: read` (or `{}`) and move write scopes down to only the specific job that needs them.",
              `WG001:${context.file}:top-broad-write:${writes.sort().join(",")}`,
            ),
          );
        }
      }
    }

    for (const job of jobEntries) {
      const jobMap = asMap(job.value);
      if (!jobMap) continue;
      const jobPermPair = getPair(jobMap, "permissions");
      if (!jobPermPair) continue;

      const scalarPerm = asString(jobPermPair.value);
      if (scalarPerm === "write-all") {
        const loc = getLocation(jobPermPair, context.lineCounter);
        findings.push(
          makeFinding(
            context,
            loc.line,
            loc.column,
            "critical",
            `Job '${job.key}' sets \`permissions: write-all\`.`,
            "Granting `write-all` gives every step and third-party action in this job full write control over the repository.",
            "Declare only the specific scopes needed by this job (for example, `contents: read` and `pull-requests: write`).",
            `WG001:${context.file}:job:${job.key}:write-all`,
          ),
        );
        continue;
      }

      const jobPermMap = asMap(jobPermPair.value);
      const writes = countWriteScopes(jobPermMap);
      if (writes.length >= 3) {
        const loc = getLocation(jobPermPair, context.lineCounter);
        findings.push(
          makeFinding(
            context,
            loc.line,
            loc.column,
            "medium",
            `Job '${job.key}' requests ${writes.length} write scopes (${writes.join(", ")}).`,
            "Combining multiple write scopes in a single job widens the blast radius if any step or action is compromised.",
            "Split unrelated privileged operations into separate jobs so each job holds only the minimal write scope it needs.",
            `WG001:${context.file}:job:${job.key}:broad-write:${writes.sort().join(",")}`,
          ),
        );
      }
    }

    return findings;
  },
};
