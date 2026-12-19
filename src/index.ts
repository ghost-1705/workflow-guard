import { realpathSync } from "node:fs";
import path from "node:path";
import { loadConfig, parseCliArgs } from "./config.js";
import { emitReport } from "./reporter.js";
import { scanWorkflows } from "./scanner.js";

const HELP_TEXT = `WorkflowGuard - Review GitHub Actions workflows for security risks

Usage:
  workflow-guard [options]

Options:
  --workflows-path <dir>       Workflows directory (default: .github/workflows)
  --severity-threshold <lvl>   low | medium | high | critical | none (default: high)
  --config <file>              Config JSON path (default: .github/workflowguard.json)
  --baseline <file>            Baseline JSON path (default: .github/workflowguard-baseline.json)
  --ignore <patterns>          Comma-separated file names/globs to ignore
  --fail-on-parse-error        Exit nonzero on malformed YAML (default)
  --no-fail-on-parse-error     Do not fail exit code on malformed YAML
  --format <fmt>               text | github | json
  -h, --help                   Show this help text
`;

export function run(argv: string[] = process.argv.slice(2), cwd: string = process.cwd()): number {
  const cli = parseCliArgs(argv);
  if (cli.help) {
    console.log(HELP_TEXT);
    return 0;
  }

  const config = loadConfig(cwd, cli);
  const result = scanWorkflows(cwd, config);
  emitReport(result, config, cli.format);
  return result.shouldFail ? 1 : 0;
}

function isDirectExecution(): boolean {
  if (typeof process === "undefined" || !process.argv[1]) {
    return false;
  }
  if (typeof require !== "undefined" && typeof module !== "undefined" && require.main === module) {
    return true;
  }
  if (typeof __filename === "string") {
    try {
      return realpathSync(path.resolve(process.argv[1])) === realpathSync(__filename);
    } catch {
      return false;
    }
  }
  return false;
}

if (isDirectExecution()) {
  try {
    const exitCode = run();
    process.exitCode = exitCode;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (process.env.GITHUB_ACTIONS === "true") {
      console.log(`::error title=WorkflowGuard error::${message}`);
    } else {
      console.error(`WorkflowGuard error: ${message}`);
    }
    process.exitCode = 1;
  }
}
