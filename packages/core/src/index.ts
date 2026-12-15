// Public harness boundary. Runtime behavior stays behind HarnessCore so
// adapters can substitute it; the remaining exports are intentional data types.

export type { BashInitialEnvironment, BashPolicyEvaluation } from "./authorization.js";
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
export type { BashDescriptorSource, BashIoContext } from "./bash/io.js";
export type { HarnessCore } from "./harness.js";
export { createHarnessCore } from "./harness.js";
export type { JudgeProvider, JudgeVerdict } from "./judge.js";
export type {
  BashAnalysisConfig,
  GlobalPolicyConfig,
  PolicyConfigurationSource,
  ProjectPoliciesConfig,
  ProjectPolicyMode,
  ResolvedPolicySource,
  ResolvedSessionPolicyConfig,
} from "./policy/config.js";
export type {
  HarnessFileAccessRequest,
  HarnessFilePermission,
  HarnessFilePermissionCheck,
  HarnessFilePermissions,
} from "./policy/file-permissions.js";
export type {
  ExecutableFilesystem,
  ExecutableFilesystemEntry,
  ExecutableFilesystemFailure,
  ExecutableFilesystemLookup,
} from "./policy/filesystem.js";
export type { PolicyRuntimeReloader } from "./policy/reload.js";
export type { LoadedPolicyRuntime, PolicyRuntimeManifest } from "./policy/runtime.js";
export type {
  BashPolicyAnalysis,
  BashPolicyEvent,
  GuardBashPolicy,
  InvocationView,
  LoadedBashPolicy,
  PermissionBashPolicy,
  PolicyDecision,
  PolicyEvaluation,
  PolicyTrace,
  ValidatedBashPolicy,
} from "./policy/types.js";
export type {
  PermissionPromptClientOptions,
  PermissionPromptRelay,
  PermissionPromptRelayOptions,
  PermissionPromptRelayRole,
  PermissionPromptRequest,
  PermissionPromptServer,
} from "./prompt.js";
