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
import { BashParserFailure, BundledBashParser, resolveBundledBashAssets, type BashParser } from "./shell.js";

export type BashParserFactory = (moduleUrl?: string) => Promise<BashParser>;

const createDefaultBashParser: BashParserFactory = (moduleUrl) =>
  BundledBashParser.create(resolveBundledBashAssets(moduleUrl ?? import.meta.url));

/**
 * Mockable operations used by harness adapters. The package root exposes this
 * interface instead of exporting the implementation modules individually.
 */
export interface IHarnessCore {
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

/** Production implementation consumed by native harness adapters. */
export class HarnessCore implements IHarnessCore {
  #parserFactory: BashParserFactory;
  #parserInitialization: Promise<void> | undefined;
  #parser: BashParser | undefined;
  #parserFailure: BashParserFailure | undefined;

  readonly nodeExecutableFilesystem: ExecutableFilesystem = nodeExecutableFilesystem;
  readonly secretBlockMessage = SECRET_BLOCK_MESSAGE;
  readonly judgeSystemPrompt = JUDGE_SYSTEM_PROMPT;
  readonly loadPolicyRuntime = loadPolicyRuntime;
  readonly createPolicyRuntimeReloader = createPolicyRuntimeReloader;
  readonly completePolicyInitialEnvironment = completePolicyInitialEnvironment;
  readonly evaluateLoadedPolicies = (
    runtime: LoadedPolicyRuntime,
    source: string,
    initialEnvironment?: BashInitialEnvironment,
    context: { readonly cwd?: string; readonly executableFilesystem?: ExecutableFilesystem } = {},
  ) => evaluateLoadedPolicies(runtime, source, initialEnvironment, { ...context, parser: this.#requireBashParser() });
  readonly checkBashFilePermissions = checkBashFilePermissions;
  readonly createPermissionPromptRelay = createPermissionPromptRelay;
  readonly isSecretPath = isSecretPath;
  readonly setJudgeProvider = setJudgeProvider;
  readonly shouldInvokeJudge = shouldInvokeJudge;
  readonly invokeJudge = invokeJudge;
  readonly buildJudgeUserPrompt = buildJudgeUserPrompt;
  readonly parseJudgeResponse = parseJudgeResponse;
  readonly createPolicyStartupError = (path: string, detail: string, cause?: unknown) =>
    new PolicyStartupError(path, detail, cause);

  constructor(parserFactory: BashParserFactory = createDefaultBashParser) {
    this.#parserFactory = parserFactory;
    Object.freeze(this);
  }

  readonly initializeBashParser = (moduleUrl?: string): Promise<void> => {
    if (this.#parserInitialization !== undefined) {
      return this.#parserInitialization;
    }

    this.#parserInitialization = Promise.resolve()
      .then(() => this.#parserFactory(moduleUrl))
      .then((parser) => {
        this.#parser = parser;
      })
      .catch((cause) => {
        const failure =
          cause instanceof BashParserFailure
            ? cause
            : new BashParserFailure(
                "Bash parser initialization failed; safety-core cannot start without its packaged parser",
                {
                  cause,
                },
              );
        this.#parserFailure = failure;
        throw failure;
      });
    return this.#parserInitialization;
  };

  #requireBashParser(): BashParser {
    if (this.#parser !== undefined) {
      return this.#parser;
    }
    throw (
      this.#parserFailure ??
      new BashParserFailure("Bash parser is not ready; await initializeBashParser() before policy evaluation")
    );
  }
}
