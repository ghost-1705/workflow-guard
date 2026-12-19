import type { Finding, Rule, RuleContext, Severity } from "../types.js";
import { asMap, asSeq, asString, getLocation, getMapValue, getPair, iterateMap, iterateSeq } from "../yaml-helpers.js";

const FULL_COMMIT_SHA_RE = /^[0-9a-f]{40}$/i;
const DOCKER_DIGEST_RE = /@sha256:[0-9a-f]{64}$/i;
const MUTABLE_BRANCH_RE = /^(main|master|dev|develop|trunk|head|latest|nightly|canary)$/i;

function classifyUnpinnedRef(usesValue: string): {
  severity: Severity;
  kind: "docker" | "branch" | "tag";
  target: string;
  ref: string;
} | null {
  const trimmed = usesValue.trim();
  if (!trimmed || trimmed.startsWith("./") || trimmed.startsWith(".\\")) {
    return null;
  }

  if (trimmed.startsWith("docker://")) {
    if (DOCKER_DIGEST_RE.test(trimmed)) {
      return null;
    }
    const image = trimmed.slice("docker://".length);
    const digestIndex = image.indexOf("@");
    const withoutDigest = digestIndex !== -1 ? image.slice(0, digestIndex) : image;
    const lastSlash = withoutDigest.lastIndexOf("/");
    const lastColon = withoutDigest.lastIndexOf(":");
    const hasTag = lastColon > lastSlash;
    const ref =
      digestIndex !== -1
        ? image.slice(digestIndex + 1) || "(invalid digest)"
        : hasTag
          ? withoutDigest.slice(lastColon + 1) || "latest"
          : "latest";
    return {
      severity: MUTABLE_BRANCH_RE.test(ref) || digestIndex !== -1 ? "high" : "medium",
      kind: "docker",
      target: trimmed,
      ref,
    };
  }

  const atIndex = trimmed.lastIndexOf("@");
  if (atIndex === -1) {
    return {
      severity: "high",
      kind: "branch",
      target: trimmed,
      ref: "(missing ref)",
    };
  }

  const target = trimmed.slice(0, atIndex);
  const ref = trimmed.slice(atIndex + 1).trim();
  if (FULL_COMMIT_SHA_RE.test(ref)) {
    return null;
  }

  const isBranch = MUTABLE_BRANCH_RE.test(ref);
  return {
    severity: isBranch ? "high" : "medium",
    kind: isBranch ? "branch" : "tag",
    target,
    ref,
  };
}

export const pinnedActionsRule: Rule = {
  id: "WG002",
  name: "Action not pinned to full commit SHA",
  description: "Detects third-party actions, reusable workflows, and container actions referenced by mutable tags or branches instead of immutable SHAs.",
  defaultSeverity: "medium",
  check(context: RuleContext): Finding[] {
    const findings: Finding[] = [];
    const root = asMap(context.doc.contents);
    if (!root) return findings;

    const jobsMap = asMap(getMapValue(root, "jobs"));
    for (const job of iterateMap(jobsMap)) {
      const jobMap = asMap(job.value);
      if (!jobMap) continue;

      const jobUsesPair = getPair(jobMap, "uses");
      const jobUses = asString(jobUsesPair?.value);
      if (jobUsesPair && jobUses) {
        const unpinned = classifyUnpinnedRef(jobUses);
        if (unpinned) {
          const loc = getLocation(jobUsesPair, context.lineCounter);
          findings.push({
            ruleId: "WG002",
            ruleName: this.name,
            severity: unpinned.severity,
            file: context.file,
            line: loc.line,
            column: loc.column,
            message: `Job '${job.key}' references reusable workflow \`${jobUses}\` using mutable ${unpinned.kind} \`${unpinned.ref}\`.`,
            whyItMatters:
              "Git tags and branches are mutable; if an upstream repository is compromised or a tag is force-pushed, your workflow silently executes untrusted code.",
            recommendation:
              `Pin \`${unpinned.target}\` to a full 40-character commit SHA and keep the version as a comment, e.g. \`uses: ${unpinned.target}@<40-char-commit-sha> # ${unpinned.ref}\`.`,
            fingerprint: `WG002:${context.file}:job:${job.key}:${unpinned.target}@${unpinned.ref}`,
          });
        }
      }

      const stepsSeq = asSeq(getMapValue(jobMap, "steps"));
      let stepIndex = 0;
      for (const stepNode of iterateSeq(stepsSeq)) {
        stepIndex += 1;
        const stepMap = asMap(stepNode);
        if (!stepMap) continue;
        const usesPair = getPair(stepMap, "uses");
        const uses = asString(usesPair?.value);
        if (!usesPair || !uses) continue;

        const unpinned = classifyUnpinnedRef(uses);
        if (!unpinned) continue;

        const loc = getLocation(usesPair, context.lineCounter);
        const stepId = asString(getMapValue(stepMap, "id")) ?? asString(getMapValue(stepMap, "name")) ?? `step-${stepIndex}`;
        const recommendation =
          unpinned.kind === "docker"
            ? `Pin the container image by immutable digest, e.g. \`${unpinned.target.replace(/@.*$/, "").replace(/:([^/:]+)$/, "")}@sha256:<64-char-digest>\`.`
            : `Pin \`${unpinned.target}\` to a full 40-character commit SHA with a version comment, e.g. \`uses: ${unpinned.target}@<40-char-commit-sha> # ${unpinned.ref}\`.`;

        findings.push({
          ruleId: "WG002",
          ruleName: this.name,
          severity: unpinned.severity,
          file: context.file,
          line: loc.line,
          column: loc.column,
          message: `Job '${job.key}' step '${stepId}' references \`${uses}\` via mutable ${unpinned.kind} \`${unpinned.ref}\`.`,
          whyItMatters:
            "Tags and branches can be moved at any time, exposing your CI environment, tokens, and secrets to supply-chain tampering.",
          recommendation,
          fingerprint: `WG002:${context.file}:job:${job.key}:${unpinned.target}@${unpinned.ref}`,
        });
      }
    }

    return findings;
  },
};
