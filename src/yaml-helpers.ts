import { isMap, isPair, isScalar, isSeq, type LineCounter, type Node, type Pair, type Scalar, type YAMLMap, type YAMLSeq } from "yaml";
import type { SourceLocation } from "./types.js";

export function getLocation(
  node: Node | Pair | null | undefined,
  lineCounter: LineCounter,
): SourceLocation {
  if (!node) {
    return { line: 1, column: 1 };
  }
  const target = isPair(node) ? (node.key as Node | null) ?? (node.value as Node | null) : node;
  const offset = target?.range?.[0];
  if (typeof offset === "number" && offset >= 0) {
    const pos = lineCounter.linePos(offset);
    return { line: pos.line, column: pos.col };
  }
  return { line: 1, column: 1 };
}

export function asMap(node: unknown): YAMLMap | null {
  return isMap(node) ? node : null;
}

export function asSeq(node: unknown): YAMLSeq | null {
  return isSeq(node) ? node : null;
}

export function asScalar(node: unknown): Scalar | null {
  return isScalar(node) ? node : null;
}

export function asString(node: unknown): string | null {
  if (isScalar(node) && node.value !== null && node.value !== undefined) {
    return String(node.value);
  }
  return null;
}

export function asBoolean(node: unknown): boolean | null {
  if (isScalar(node) && typeof node.value === "boolean") {
    return node.value;
  }
  if (isScalar(node) && typeof node.value === "string") {
    const normalized = node.value.trim().toLowerCase();
    if (normalized === "true") return true;
    if (normalized === "false") return false;
  }
  return null;
}

export function getPair(map: YAMLMap | null | undefined, keyName: string): Pair | null {
  if (!map) return null;
  for (const item of map.items) {
    if (isPair(item) && asString(item.key) === keyName) {
      return item;
    }
  }
  return null;
}

export function getMapValue(map: YAMLMap | null | undefined, keyName: string): Node | null {
  const pair = getPair(map, keyName);
  return (pair?.value as Node | null) ?? null;
}

export interface MapEntry {
  key: string;
  pair: Pair;
  value: Node | null;
}

export function iterateMap(map: YAMLMap | null | undefined): MapEntry[] {
  if (!map) return [];
  const entries: MapEntry[] = [];
  for (const item of map.items) {
    if (!isPair(item)) continue;
    const key = asString(item.key);
    if (key === null) continue;
    entries.push({
      key,
      pair: item,
      value: (item.value as Node | null) ?? null,
    });
  }
  return entries;
}

export function iterateSeq(seq: YAMLSeq | null | undefined): Node[] {
  if (!seq) return [];
  return seq.items.filter((item): item is Node => item !== null && item !== undefined);
}

/**
 * Extract all `${{ ... }}` expression bodies from a string without executing anything.
 */
export function extractExpressions(input: string): Array<{ raw: string; expr: string; index: number }> {
  const results: Array<{ raw: string; expr: string; index: number }> = [];
  const pattern = /\$\{\{([\s\S]*?)\}\}/g;
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(input)) !== null) {
    results.push({
      raw: match[0],
      expr: (match[1] ?? "").trim(),
      index: match.index,
    });
  }
  return results;
}

/**
 * Resolve the top-level `on` trigger names from a GitHub Actions workflow document.
 * Note: YAML 1.1 parsers sometimes parse `on` as boolean `true`, though YAML 1.2 (`yaml` v2) keeps `"on"`.
 * We check both `"on"` and `"true"` keys defensively.
 */
export function getTriggerNames(root: YAMLMap | null): Set<string> {
  const triggers = new Set<string>();
  if (!root) return triggers;
  const onNode = getMapValue(root, "on") ?? getMapValue(root, "true");
  if (!onNode) return triggers;

  const single = asString(onNode);
  if (single) {
    triggers.add(single);
    return triggers;
  }

  const seq = asSeq(onNode);
  if (seq) {
    for (const item of iterateSeq(seq)) {
      const s = asString(item);
      if (s) triggers.add(s);
    }
    return triggers;
  }

  const map = asMap(onNode);
  if (map) {
    for (const entry of iterateMap(map)) {
      triggers.add(entry.key);
    }
  }
  return triggers;
}

/**
 * Return the `on` pair (for source location) and the `pull_request_target` node if present.
 */
export function getTriggerNode(root: YAMLMap | null, triggerName: string): Node | Pair | null {
  if (!root) return null;
  const onPair = getPair(root, "on") ?? getPair(root, "true");
  if (!onPair) return null;

  const onNode = onPair.value as Node | null;
  if (asString(onNode) === triggerName) {
    return onNode;
  }
  const seq = asSeq(onNode);
  if (seq) {
    for (const item of iterateSeq(seq)) {
      if (asString(item) === triggerName) return item;
    }
  }
  const map = asMap(onNode);
  if (map) {
    const pair = getPair(map, triggerName);
    if (pair) return pair;
  }
  return null;
}

/**
 * Normalize an `actions/checkout` `uses:` string (strips version/SHA) and returns true if it matches checkout.
 */
export function isCheckoutAction(uses: string): boolean {
  const ref = uses.split("@")[0]?.trim().toLowerCase() ?? "";
  return ref === "actions/checkout";
}
