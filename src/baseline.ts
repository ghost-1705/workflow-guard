import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import type { BaselineEntry, BaselineFile, Finding, SuppressedFinding } from "./types.js";

function normalizeRelPath(p: string): string {
  return p.replace(/\\/g, "/").replace(/^\.\//, "");
}

const ISO_DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/;

function parseValidExpiryDate(expires: string): Date | null {
  const match = ISO_DATE_RE.exec(expires.trim());
  if (!match) return null;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const parsed = new Date(Date.UTC(year, month - 1, day, 23, 59, 59));
  if (
    parsed.getUTCFullYear() !== year ||
    parsed.getUTCMonth() !== month - 1 ||
    parsed.getUTCDate() !== day
  ) {
    return null;
  }
  return parsed;
}

function isExpired(expires: string | undefined, referenceDate: Date): boolean {
  if (!expires) return false;
  const parsed = parseValidExpiryDate(expires);
  if (!parsed) {
    return true;
  }
  return parsed.getTime() < referenceDate.getTime();
}

export function loadBaseline(cwd: string, baselinePath: string): BaselineFile {
  const resolved = path.resolve(cwd, baselinePath);
  if (!existsSync(resolved)) {
    return { entries: [] };
  }

  const raw = readFileSync(resolved, "utf8");
  const parsed = JSON.parse(raw) as unknown;
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Baseline file '${baselinePath}' must contain a JSON object with an 'entries' array.`);
  }

  const entriesRaw = (parsed as { entries?: unknown }).entries;
  if (!Array.isArray(entriesRaw)) {
    throw new Error(`Baseline file '${baselinePath}' must contain an 'entries' array.`);
  }

  const entries: BaselineEntry[] = [];
  for (const item of entriesRaw) {
    if (!item || typeof item !== "object") continue;
    const rec = item as Record<string, unknown>;
    if (typeof rec.ruleId !== "string" || typeof rec.file !== "string") {
      throw new Error(`Each baseline entry in '${baselinePath}' must define string 'ruleId' and 'file' fields.`);
    }
    let expires: string | undefined;
    if (rec.expires !== undefined) {
      if (typeof rec.expires !== "string" || !parseValidExpiryDate(rec.expires)) {
        throw new Error(
          `Invalid baseline 'expires' date '${String(rec.expires)}' in '${baselinePath}'. Expected valid YYYY-MM-DD date.`,
        );
      }
      expires = rec.expires.trim();
    }

    entries.push({
      ruleId: rec.ruleId.trim().toUpperCase(),
      file: normalizeRelPath(rec.file),
      fingerprint: typeof rec.fingerprint === "string" ? rec.fingerprint.trim() : undefined,
      reason: typeof rec.reason === "string" ? rec.reason : undefined,
      expires,
    });
  }

  return { entries };
}

export function applyBaseline(
  findings: Finding[],
  baseline: BaselineFile,
  referenceDate: Date = new Date(),
): { active: Finding[]; suppressed: SuppressedFinding[] } {
  if (baseline.entries.length === 0) {
    return { active: findings, suppressed: [] };
  }

  const activeEntries = baseline.entries.filter((entry) => !isExpired(entry.expires, referenceDate));
  const active: Finding[] = [];
  const suppressed: SuppressedFinding[] = [];

  for (const finding of findings) {
    const normalizedFindingFile = normalizeRelPath(finding.file);
    const matched = activeEntries.find((entry) => {
      if (entry.ruleId !== finding.ruleId.toUpperCase()) return false;
      if (entry.file !== "*" && entry.file !== normalizedFindingFile) return false;
      if (!entry.fingerprint) return true;
      return finding.fingerprint === entry.fingerprint || finding.fingerprint.startsWith(entry.fingerprint);
    });

    if (matched) {
      suppressed.push({
        ...finding,
        suppressionReason: matched.reason ?? "Accepted in baseline",
      });
    } else {
      active.push(finding);
    }
  }

  return { active, suppressed };
}
