import type { Rule } from "../types.js";
import { checkoutCredentialsRule } from "./checkout-credentials.js";
import { permissionsRule } from "./permissions.js";
import { pinnedActionsRule } from "./pinned-actions.js";
import { pullRequestTargetRule } from "./pull-request-target.js";
import { scriptInjectionRule } from "./script-injection.js";
import { secretExposureRule } from "./secret-exposure.js";

export const ALL_RULES: readonly Rule[] = [
  permissionsRule,
  pinnedActionsRule,
  pullRequestTargetRule,
  scriptInjectionRule,
  checkoutCredentialsRule,
  secretExposureRule,
];

export {
  permissionsRule,
  pinnedActionsRule,
  pullRequestTargetRule,
  scriptInjectionRule,
  checkoutCredentialsRule,
  secretExposureRule,
};
