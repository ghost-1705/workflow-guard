import type { Document, LineCounter } from "yaml";

export type Severity = "low" | "medium" | "high" | "critical";
export type SeverityThreshold = Severity | "none";

export const SEVERITY_ORDER: Record<Severity, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export interface SourceLocation {
  line: number;
  column: number;
}

export interface Finding {
  ruleId: string;
  ruleName: string;
  severity: Severity;
  file: string;
  line: number;
  column: number;
  message: string;
  whyItMatters: string;
  recommendation: string;
  /** Deterministic scope key (excluding volatile line numbers) for baseline matching. */
  fingerprint: string;
}

export interface SuppressedFinding extends Finding {
  suppressionReason?: string;
}

export interface ParseIssue {
  file: string;
  line: number;
  column: number;
  message: string;
}

export interface RuleContext {
  file: string;
  rawContent: string;
  doc: Document.Parsed;
  lineCounter: LineCounter;
}

export interface Rule {
  id: string;
  name: string;
  description: string;
  defaultSeverity: Severity;
  check(context: RuleContext): Finding[];
}

export interface BaselineEntry {
  ruleId: string;
  file: string;
  /** Optional exact fingerprint or prefix/substring match, or omit to match any finding for ruleId + file. */
  fingerprint?: string;
  reason?: string;
  /** Optional ISO date (YYYY-MM-DD); expired entries do not suppress findings. */
  expires?: string;
}

export interface BaselineFile {
  entries: BaselineEntry[];
}

export interface WorkflowGuardConfig {
  workflowsPath: string;
  severityThreshold: SeverityThreshold;
  configFile: string;
  baselineFile: string;
  ignorePaths: string[];
  disabledRules: string[];
  failOnParseError: boolean;
}

export interface ScanResult {
  scannedFiles: string[];
  ignoredFiles: string[];
  parseIssues: ParseIssue[];
  findings: Finding[];
  suppressedFindings: SuppressedFinding[];
  highestSeverity: Severity | "none";
  shouldFail: boolean;
}
