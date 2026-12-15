import type { BashInitialEnvironment, BashPolicyEvaluation } from "./authorization.js";
import { completePolicyInitialEnvironment } from "./bash/policy-environment.js";
import {
  buildJudgeUserPrompt,
  invokeJudge,
  JUDGE_SYSTEM_PROMPT,
  type JudgeProvider,
  type JudgeVerdict,
  parseJudgeResponse,
  setJudgeProvider,
  shouldInvokeJudge,
} from "./judge.js";
import { SECRET_BLOCK_MESSAGE } from "./messages.js";
import { PolicyStartupError } from "./policy/config.js";
import { checkBashFilePermissions, type HarnessFilePermissions } from "./policy/file-permissions.js";
import { type ExecutableFilesystem, nodeExecutableFilesystem } from "./policy/filesystem.js";
import { createPolicyRuntimeReloader, type PolicyRuntimeReloader } from "./policy/reload.js";
import { evaluateLoadedPolicies, type LoadedPolicyRuntime, loadPolicyRuntime } from "./policy/runtime.js";
import type { PermissionPromptRelay, PermissionPromptRelayOptions } from "./prompt.js";
import { createPermissionPromptRelay } from "./prompt.js";
import { isSecretPath } from "./secrets.js";
import { initBundledBashParser } from "./shell.js";

/**
 * Mockable operations used by harness adapters. The package root exposes this
 * interface instead of exporting the implementation modules individually.
 */
export interface HarnessCore {
  readonly nodeExecutableFilesystem: ExecutableFilesystem;
  readonly secretBlockMessage: string;
  readonly judgeSystemPrompt: string;
  initializeBashParser(moduleUrl?: string): Promise<void>;
  loadPolicyRuntime(
    cwd: string,
    environment?: Readonly<Record<string, string | undefined>>,
  ): Promise<LoadedPolicyRuntime>;
  createPolicyRuntimeReloader(
    loadRuntime: (cwd: string) => Promise<LoadedPolicyRuntime>,
    initial?: Promise<LoadedPolicyRuntime>,
  ): PolicyRuntimeReloader;
  completePolicyInitialEnvironment(environment: Readonly<Record<string, string | undefined>>): BashInitialEnvironment;
  evaluateLoadedPolicies(
    runtime: LoadedPolicyRuntime,
    source: string,
    initialEnvironment?: BashInitialEnvironment,
    context?: { readonly cwd?: string; readonly executableFilesystem?: ExecutableFilesystem },
  ): BashPolicyEvaluation;
  checkBashFilePermissions(
    evaluation: BashPolicyEvaluation,
    permissions?: HarnessFilePermissions,
  ): Promise<BashPolicyEvaluation>;
  createPermissionPromptRelay(options?: PermissionPromptRelayOptions): Promise<PermissionPromptRelay>;
  isSecretPath(path: string): boolean;
  setJudgeProvider(provider: JudgeProvider | null): void;
  shouldInvokeJudge(command: string): boolean;
  invokeJudge(command: string, signal?: AbortSignal): Promise<JudgeVerdict | null>;
  buildJudgeUserPrompt(command: string): string;
  parseJudgeResponse(text: string): JudgeVerdict;
  createPolicyStartupError(path: string, detail: string, cause?: unknown): Error;
}

/** Create the production implementation consumed by native harness adapters. */
export function createHarnessCore(): HarnessCore {
  return Object.freeze({
    nodeExecutableFilesystem,
    secretBlockMessage: SECRET_BLOCK_MESSAGE,
    judgeSystemPrompt: JUDGE_SYSTEM_PROMPT,
    initializeBashParser: initBundledBashParser,
    loadPolicyRuntime,
    createPolicyRuntimeReloader,
    completePolicyInitialEnvironment,
    evaluateLoadedPolicies,
    checkBashFilePermissions,
    createPermissionPromptRelay,
    isSecretPath,
    setJudgeProvider,
    shouldInvokeJudge,
    invokeJudge,
    buildJudgeUserPrompt,
    parseJudgeResponse,
    createPolicyStartupError: (path: string, detail: string, cause?: unknown) =>
      new PolicyStartupError(path, detail, cause),
  });
}
