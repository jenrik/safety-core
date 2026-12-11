// Public entrypoint of the LLM safety-hook shared core. Adapters should
// import from here rather than reaching into individual modules.
// Every harness consumes the loaded DSL policy runtime.

export * from "./audit.js";
export * from "./authorization.js";
export type {
  BashAssignment,
  BashCommand,
  BashCommandSubstitutionWord,
  BashConcatenationWord,
  BashExpansionWord,
  BashFunction,
  BashGroup,
  BashIf,
  BashList,
  BashLiteralWord,
  BashParseFailure,
  BashPipeline,
  BashProgram,
  BashRedirect,
  BashRedirectKind,
  BashStatement,
  BashSubshell,
  BashUnsupported,
  BashUnsupportedWord,
  BashWord,
  SourceSpan,
} from "./bash/cst.js";
export * from "./bash/io.js";
export {
  completePolicyInitialEnvironment,
  POLICY_ENVIRONMENT_ROUTES,
  policyInitialEnvironment,
} from "./bash/policy-environment.js";
export * from "./config.js";
export * from "./judge.js";
export * from "./messages.js";
export * from "./patterns.js";
export * from "./policy/config.js";
export * from "./policy/evaluate.js";
export * from "./policy/events.js";
export * from "./policy/executable.js";
export * from "./policy/file-permissions.js";
export * from "./policy/filesystem.js";
export * from "./policy/load.js";
export * from "./policy/opencode-file-permissions.js";
export * from "./policy/opencode-preflight.js";
export * from "./policy/reload.js";
export * from "./policy/runtime.js";
export * from "./policy/session.js";
export * from "./policy/trace.js";
export * from "./policy/types.js";
export * from "./prompt.js";
export * from "./secrets.js";
export type { BundledBashAssets } from "./shell.js";
export {
  assertBashParserInitialized,
  BashParserFailure,
  basename,
  discoverWasmDir,
  initBashParser,
  initBundledBashParser,
  isBashParserFailure,
  isBashParserInitialized,
  matchesAnyGlob,
  parseBashProgram,
  resolveBundledBashAssets,
} from "./shell.js";
