import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import type { SeverityThreshold, WorkflowGuardConfig } from "./types.js";

const VALID_THRESHOLDS = new Set<SeverityThreshold>(["low", "medium", "high", "critical", "none"]);

export interface RawConfigFile {
  workflowsPath?: string;
  severityThreshold?: string;
  baselineFile?: string;
  ignorePaths?: string[];
  disabledRules?: string[];
  failOnParseError?: boolean;
}

export interface CliOptions {
  workflowsPath?: string;
  severityThreshold?: string;
  configFile?: string;
  baselineFile?: string;
  ignorePaths?: string[];
  failOnParseError?: boolean;
  format?: "text" | "github" | "json";
  help?: boolean;
}

export function parseThreshold(value: string, source: string): SeverityThreshold {
  const normalized = value.trim().toLowerCase() as SeverityThreshold;
  if (!VALID_THRESHOLDS.has(normalized)) {
    throw new Error(
      `Invalid severity threshold '${value}' from ${source}. Expected one of: low, medium, high, critical, none.`,
    );
  }
  return normalized;
}

function parseBooleanInput(value: string | undefined): boolean | undefined {
  if (value === undefined || value.trim() === "") return undefined;
  const norm = value.trim().toLowerCase();
  if (norm === "true" || norm === "1" || norm === "yes") return true;
  if (norm === "false" || norm === "0" || norm === "no") return false;
  throw new Error(`Invalid boolean value '${value}'. Expected 'true' or 'false'.`);
}

function splitCsv(value: string | undefined): string[] {
  if (!value) return [];
  return value
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

function getActionInput(name: string): string | undefined {
  const directKey = `INPUT_${name.toUpperCase()}`;
  const underscoreKey = `INPUT_${name.replace(/-/g, "_").toUpperCase()}`;
  const val = process.env[directKey] ?? process.env[underscoreKey];
  return val !== undefined && val.trim() !== "" ? val : undefined;
}

function requireFlagValue(argv: string[], index: number, flag: string): string {
  const next = argv[index + 1];
  if (next === undefined || next.startsWith("-")) {
    throw new Error(`Missing value for CLI flag '${flag}'. Run with --help to see supported flags.`);
  }
  return next;
}

export function parseCliArgs(argv: string[]): CliOptions {
  const opts: CliOptions = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg) continue;
    if (arg === "--help" || arg === "-h") {
      opts.help = true;
    } else if (arg === "--workflows-path") {
      opts.workflowsPath = requireFlagValue(argv, i, arg);
      i += 1;
    } else if (arg === "--severity-threshold") {
      opts.severityThreshold = requireFlagValue(argv, i, arg);
      i += 1;
    } else if (arg === "--config") {
      opts.configFile = requireFlagValue(argv, i, arg);
      i += 1;
    } else if (arg === "--baseline") {
      opts.baselineFile = requireFlagValue(argv, i, arg);
      i += 1;
    } else if (arg === "--ignore") {
      opts.ignorePaths = splitCsv(requireFlagValue(argv, i, arg));
      i += 1;
    } else if (arg === "--fail-on-parse-error") {
      opts.failOnParseError = true;
    } else if (arg === "--no-fail-on-parse-error") {
      opts.failOnParseError = false;
    } else if (arg === "--format") {
      const fmt = requireFlagValue(argv, i, arg).toLowerCase();
      i += 1;
      if (fmt === "text" || fmt === "github" || fmt === "json") {
        opts.format = fmt;
      } else {
        throw new Error(`Invalid --format '${fmt}'. Expected text, github, or json.`);
      }
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown CLI flag '${arg}'. Run with --help to see supported flags.`);
    } else {
      throw new Error(`Unexpected positional argument '${arg}'. Run with --help to see supported flags.`);
    }
  }
  return opts;
}

export function loadConfig(
  cwd: string,
  cli: CliOptions = {},
): WorkflowGuardConfig {
  const defaultConfigPath = ".github/workflowguard.json";
  const configPathRaw = cli.configFile ?? getActionInput("config-file") ?? defaultConfigPath;
  const resolvedConfigPath = path.resolve(cwd, configPathRaw);

  let fileConfig: RawConfigFile = {};
  const explicitConfigProvided = Boolean(cli.configFile || getActionInput("config-file"));
  if (existsSync(resolvedConfigPath)) {
    const raw = readFileSync(resolvedConfigPath, "utf8");
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error(`Config file '${configPathRaw}' must contain a JSON object.`);
    }
    fileConfig = parsed as RawConfigFile;
  } else if (explicitConfigProvided && configPathRaw !== defaultConfigPath) {
    throw new Error(`Specified config file '${configPathRaw}' does not exist.`);
  }

  const workflowsPath =
    cli.workflowsPath ??
    getActionInput("workflows-path") ??
    fileConfig.workflowsPath ??
    ".github/workflows";

  const thresholdRaw =
    cli.severityThreshold ??
    getActionInput("severity-threshold") ??
    fileConfig.severityThreshold ??
    "high";
  const severityThreshold = parseThreshold(thresholdRaw, "configuration");

  const baselineFile =
    cli.baselineFile ??
    getActionInput("baseline-file") ??
    fileConfig.baselineFile ??
    ".github/workflowguard-baseline.json";

  const envIgnores = splitCsv(getActionInput("ignore-paths"));
  const ignorePaths = Array.from(
    new Set([
      ...(Array.isArray(fileConfig.ignorePaths) ? fileConfig.ignorePaths : []),
      ...envIgnores,
      ...(cli.ignorePaths ?? []),
    ]),
  );

  const disabledRules = Array.isArray(fileConfig.disabledRules)
    ? fileConfig.disabledRules.map((r) => String(r).trim().toUpperCase()).filter(Boolean)
    : [];

  const envFailOnParse = parseBooleanInput(getActionInput("fail-on-parse-error"));
  const failOnParseError =
    cli.failOnParseError ?? envFailOnParse ?? fileConfig.failOnParseError ?? true;

  return {
    workflowsPath,
    severityThreshold,
    configFile: configPathRaw,
    baselineFile,
    ignorePaths,
    disabledRules,
    failOnParseError,
  };
}
