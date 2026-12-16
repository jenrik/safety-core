import { resolve } from "node:path";

import {
  type BashPolicyEvaluation,
  HarnessCore,
  type ExecutableFilesystem,
  type IHarnessCore,
  type HarnessFilePermissions,
  type JudgeProvider,
  type LoadedPolicyRuntime,
} from "@safety-core/core";

import {
  createOpenCodeFilePermissions,
  type OpenCodeFilePermissionContext,
  type PermissionClient,
} from "./src/file-permissions.js";
import { createOpenCodeBashPreflights, openCodeBashPermissionStatus } from "./src/preflight.js";
import { OPENCODE_POLICY_RELOAD_COMMAND } from "./src/reload.js";

export interface PluginDependencies {
  readonly core?: IHarnessCore;
  readonly runtime?: LoadedPolicyRuntime;
  readonly loadRuntime?: (cwd: string) => Promise<LoadedPolicyRuntime>;
  readonly evaluatePolicies?: (
    runtime: LoadedPolicyRuntime,
    source: string,
    context?: { readonly cwd?: string; readonly executableFilesystem?: ExecutableFilesystem },
  ) => BashPolicyEvaluation;
  readonly executableFilesystem?: ExecutableFilesystem;
  readonly filePermissions?: (context: OpenCodeFilePermissionContext) => HarnessFilePermissions;
  /**
   * Environment used for configuration discovery, inherited policy facts, and
   * prompt relay forwarding. Defaults to `process.env`.
   */
  readonly environment?: Record<string, string | undefined>;
}

export type ToolEvent = {
  readonly tool: string;
  readonly sessionID: string;
  readonly id: string;
  readonly input: unknown;
};

export type PermissionEvent = {
  readonly action: string;
  readonly sessionID: string;
  readonly source?: { readonly type?: string; readonly id?: string };
  effect: "allow" | "ask" | "deny";
};

type Registration = { dispose(): Promise<void> };

export type Context = {
  readonly location: { readonly directory: string; readonly worktree?: string };
  readonly agent: { list(): Promise<unknown> };
  readonly session: {
    get(input: { readonly sessionID: string }): Promise<unknown>;
    context(input: { readonly sessionID: string }): Promise<unknown>;
  };
  readonly command: {
    transform(
      callback: (editor: { add(definition: OpenCodeV2Command): void }) => void,
    ): Promise<Registration>;
  };
  readonly tool: {
    hook(
      name: "execute.before" | "execute.after",
      callback: (event: ToolEvent) => Promise<void> | void,
    ): Promise<Registration>;
  };
  readonly permission: {
    hook(name: "evaluate", callback: (event: PermissionEvent) => Promise<void>): Promise<unknown>;
  };
  readonly event: { subscribe(options: { readonly signal: AbortSignal }): AsyncIterable<unknown> };
};

type OpenCodeV2Command = {
  readonly name: string;
  readonly description?: string;
  readonly execute: (input: unknown) => Promise<void>;
};

export type PolicyRuntime = {
  before(event: ToolEvent): Promise<void>;
  after(event: ToolEvent): void;
  evaluatePermission(event: PermissionEvent): Promise<void>;
  reload(): Promise<void>;
  sessionDeleted(sessionID: string): void;
};

/** Build the policy lifecycle from native V2 tool and permission events. */
export async function createPolicyRuntime(
  dependencies: PluginDependencies,
  context: Pick<Context, "location" | "agent" | "session">,
): Promise<PolicyRuntime> {
  const core: IHarnessCore = dependencies.core ?? new HarnessCore();
  await core.initializeBashParser();
  const cwd = context.location.directory;
  const environment = dependencies.environment ?? process.env;
  const runtime = core.createPolicyRuntimeReloader(
    dependencies.loadRuntime ?? ((directory: string) => core.loadPolicyRuntime(directory, environment)),
    dependencies.runtime === undefined ? undefined : Promise.resolve(dependencies.runtime),
  );
  await runtime.ensure(cwd);
  const executableFilesystem = dependencies.executableFilesystem ?? core.nodeExecutableFilesystem;
  const evaluate =
    dependencies.evaluatePolicies ??
    ((
      loaded: LoadedPolicyRuntime,
      source: string,
      policyContext?: { readonly cwd?: string; readonly executableFilesystem?: ExecutableFilesystem },
    ) =>
      core.evaluateLoadedPolicies(loaded, source, core.completePolicyInitialEnvironment(environment), policyContext));
  const preflights = createOpenCodeBashPreflights();
  // OpenCode has no permission dialog of its own, so it forwards deferred
  // nested prompts to a root harness and never claims the root endpoint.
  const promptRelay = await core.createPermissionPromptRelay({ disableServer: true, environment });
  let poisoned: string | undefined;
  core.setJudgeProvider(buildJudgeProvider());

  const evaluateCommand = async (source: string, event: ToolEvent, workdir: string) => {
    const permissionContext: OpenCodeFilePermissionContext = {
      directory: cwd,
      ...(context.location.worktree === undefined ? {} : { worktree: context.location.worktree }),
      sessionID: event.sessionID,
      callID: event.id,
    };
    return core.checkBashFilePermissions(
      evaluate(runtime.current()!, source, { cwd: workdir, executableFilesystem }),
      dependencies.filePermissions?.(permissionContext) ??
        createOpenCodeFilePermissions(permissionClient(context), permissionContext),
    );
  };
  const poison = (error: unknown) => {
    const reason = error instanceof Error ? `Safety policy failed: ${error.message}` : "Safety policy failed";
    poisoned = reason;
    preflights.clear();
    return reason;
  };

  return {
    async before(event) {
      const args = asRecord(event.input);
      if (event.tool === "read" && core.isSecretPath(String(args.filePath ?? args.file_path ?? args.path ?? ""))) {
        throw new Error(`Blocked by safety policy: ${core.secretBlockMessage}`);
      }
      if (event.tool !== "shell") {
        return;
      }
      if (poisoned) {
        throw new Error(poisoned);
      }
      const source = String(args.command ?? "");
      const workdir = typeof args.workdir === "string" ? resolve(cwd, args.workdir) : cwd;
      const token = preflights.begin({ sessionID: event.sessionID, callID: event.id }, source, workdir, event.input);

      let result: BashPolicyEvaluation;
      try {
        result = await evaluateCommand(source, event, workdir);
      } catch (error) {
        preflights.discard(token);
        throw new Error(poison(error));
      }

      if (result.decision === "deny") {
        preflights.discard(token);
        throw new Error(blockReason(result));
      }

      if (core.shouldInvokeJudge(source)) {
        let verdict: Awaited<ReturnType<IHarnessCore["invokeJudge"]>>;
        try {
          verdict = await core.invokeJudge(source);
        } catch (error) {
          preflights.discard(token);
          throw error;
        }
        if (verdict && !verdict.safe) {
          preflights.discard(token);
          throw new Error(`Blocked by safety policy: ${verdict.reasoning}`);
        }
      }

      preflights.complete(token, result);
    },
    after(event) {
      if (event.tool === "shell") {
        preflights.finish({ sessionID: event.sessionID, callID: event.id }, event.input);
      }
    },
    async evaluatePermission(event) {
      if (event.action !== "shell" && event.action !== "bash") {
        return;
      }
      if (poisoned) {
        event.effect = "deny";
        return;
      }
      const callID = event.source?.type === "tool" ? event.source.id : undefined;
      const preflight = preflights.get({ sessionID: event.sessionID, callID });
      event.effect = openCodeBashPermissionStatus(preflight, event.effect);
      if (event.effect !== "ask" || preflight?.kind !== "complete" || preflight.evaluation.decision !== "defer") {
        return;
      }
      const approved = await promptRelay.forward({
        title: "Safety permission required",
        message: `Nested OpenCode requires approval to execute:\n\n${preflight.source}\n\nAllow it once?`,
      });
      if (approved !== undefined) {
        event.effect = approved ? "allow" : "deny";
      }
    },
    async reload() {
      preflights.clear();
      try {
        await runtime.reload(cwd);
        poisoned = undefined;
      } catch {
        // Keep the known-good runtime active when replacement configuration is invalid.
      }
    },
    sessionDeleted(sessionID) {
      preflights.clearSession(sessionID);
    },
  };
}

export async function registerOpenCodeV2ReloadCommand(
  command: Context["command"],
  reloadPolicies: () => Promise<void>,
): Promise<Registration> {
  return command.transform((editor) => {
    editor.add({
      name: OPENCODE_POLICY_RELOAD_COMMAND,
      description: "Reload safety-core policies",
      execute: reloadPolicies,
    });
  });
}

export default {
  id: "safety-core",
  async setup(context: Context, dependencies: PluginDependencies = {}) {
    const policy = await createPolicyRuntime(dependencies, context);
    const reloadCommand = await registerOpenCodeV2ReloadCommand(context.command, () => policy.reload());
    const toolBefore = await context.tool.hook("execute.before", (event) => policy.before(event));
    const toolAfter = await context.tool.hook("execute.after", (event) => policy.after(event));
    await context.permission.hook("evaluate", (event) => policy.evaluatePermission(event));

    const events = new AbortController();
    void consumeEvents(context.event.subscribe({ signal: events.signal }), policy).catch(() => {});
    return async () => {
      events.abort();
      await Promise.all([toolBefore.dispose(), toolAfter.dispose(), reloadCommand.dispose()]);
    };
  },
};

async function consumeEvents(events: AsyncIterable<unknown>, policy: PolicyRuntime): Promise<void> {
  for await (const event of events) {
    const record = asRecord(event);
    if (record.type !== "session.deleted") {
      continue;
    }
    const properties = asRecord(record.properties);
    const info = asRecord(properties.info);
    if (typeof info.id === "string") {
      policy.sessionDeleted(info.id);
    }
  }
}

function permissionClient(
  context: Pick<Context, "location" | "agent" | "session">,
): PermissionClient {
  return {
    app: { agents: async () => ({ data: await context.agent.list() }) },
    session: {
      get: async (input) => ({
        data: await context.session.get({ sessionID: String(asRecord(input).sessionID ?? "") }),
      }),
      messages: async (input) => ({
        data: await context.session.context({ sessionID: String(asRecord(input).sessionID ?? "") }),
      }),
    },
  };
}

function asRecord(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

export function blockReason(result: BashPolicyEvaluation): string {
  if (result.filePermissionChecks?.some((check) => check.decision === "deny")) {
    return "Blocked by safety policy: harness denied shell redirect file access";
  }
  const denial = result.traces.find((trace) => trace.decision.kind === "deny");
  const reason =
    (denial?.decision.kind === "deny"
      ? denial.decision.reason?.map((part) => (part.kind === "literal" ? part.value : String(part.value))).join("")
      : undefined) ?? "Bash policy denied this command";
  return `Blocked by safety policy: ${reason}`;
}

export function buildJudgeProvider(): JudgeProvider | null {
  // TODO use the OpenCode providers to get inference for the judge
  return null;
}
