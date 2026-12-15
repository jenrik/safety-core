// Public harness boundary. Runtime behavior stays behind HarnessCore so
// adapters can substitute it; the remaining exports are adapter-facing types.

export type { BashPolicyEvaluation } from "./authorization.js";
export type { HarnessCore } from "./harness.js";
export { createHarnessCore } from "./harness.js";
export type { JudgeProvider, JudgeVerdict } from "./judge.js";
export type { HarnessFilePermission, HarnessFilePermissions } from "./policy/file-permissions.js";
export type { ExecutableFilesystem } from "./policy/filesystem.js";
export type { LoadedPolicyRuntime } from "./policy/runtime.js";
export type { PermissionPromptRelay } from "./prompt.js";
