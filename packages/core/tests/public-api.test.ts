import { expect, test } from "bun:test";
import * as core from "@safety-core/core";

const harnessOperations = [
  "buildJudgeUserPrompt",
  "checkBashFilePermissions",
  "completePolicyInitialEnvironment",
  "createPermissionPromptRelay",
  "createPolicyRuntimeReloader",
  "createPolicyStartupError",
  "evaluateLoadedPolicies",
  "initializeBashParser",
  "invokeJudge",
  "isSecretPath",
  "loadPolicyRuntime",
  "nodeExecutableFilesystem",
  "parseJudgeResponse",
  "secretBlockMessage",
  "setJudgeProvider",
  "shouldInvokeJudge",
  "judgeSystemPrompt",
].sort();

test("the core package root exports only its mockable runtime factory", () => {
  expect(Object.keys(core)).toEqual(["createHarnessCore"]);
});

test("the production harness core implements the declared adapter operations", () => {
  expect(Object.keys(core.createHarnessCore()).sort()).toEqual(harnessOperations);
});
