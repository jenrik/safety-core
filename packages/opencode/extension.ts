import { resolve } from "node:path";

import {
  type BashPolicyEvaluation,
  buildJudgeUserPrompt,
  checkBashFilePermissions,
  completePolicyInitialEnvironment,
  createPermissionPromptRelay,
  createPolicyRuntimeReloader,
  type ExecutableFilesystem,
  evaluateLoadedPolicies,
  type HarnessFilePermissions,
  initBundledBashParser,
  invokeJudge,
  isSecretPath,
  JUDGE_SYSTEM_PROMPT,
  type JudgeProvider,
  type LoadedPolicyRuntime,
  loadPolicyRuntime,
  nodeExecutableFilesystem,
  parseJudgeResponse,
  SECRET_BLOCK_MESSAGE,
  setJudgeProvider,
  shouldInvokeJudge,
} from "@safety-core/core";

import {
  createOpenCodeFilePermissions,
  type OpenCodeFilePermissionContext,
  type OpenCodePermissionClient,
} from "./src/file-permissions.js";
import { createOpenCodeBashPreflights, openCodeBashPermissionStatus } from "./src/preflight.js";
import { OPENCODE_POLICY_RELOAD_COMMAND } from "./src/reload.js";

export interface OpenCodeV2PluginDependencies {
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

export type OpenCodeV2ToolEvent = {
  readonly tool: string;
  readonly sessionID: string;
  readonly id: string;
  readonly input: unknown;
};

export type OpenCodeV2PermissionEvent = {
  readonly action: string;
  readonly sessionID: string;
  readonly source?: { readonly type?: string; readonly id?: string };
  effect: "allow" | "ask" | "deny";
};

type OpenCodeV2Registration = { dispose(): Promise<void> };

export type OpenCodeV2Context = {
  readonly location: { readonly directory: string; readonly worktree?: string };
  readonly agent: { list(): Promise<unknown> };
  readonly session: {
    get(input: { readonly sessionID: string }): Promise<unknown>;
    context(input: { readonly sessionID: string }): Promise<unknown>;
  };
  readonly command: {
    transform(
      callback: (editor: { add(definition: OpenCodeV2Command): void }) => void,
    ): Promise<OpenCodeV2Registration>;
  };
  readonly tool: {
    hook(
      name: "execute.before" | "execute.after",
      callback: (event: OpenCodeV2ToolEvent) => Promise<void> | void,
    ): Promise<OpenCodeV2Registration>;
  };
  readonly permission: {
    hook(name: "evaluate", callback: (event: OpenCodeV2PermissionEvent) => Promise<void>): Promise<unknown>;
  };
  readonly event: { subscribe(options: { readonly signal: AbortSignal }): AsyncIterable<unknown> };
};

type OpenCodeV2Command = {
  readonly name: string;
  readonly description?: string;
  readonly execute: (input: unknown) => Promise<void>;
};

export type OpenCodeV2PolicyRuntime = {
  before(event: OpenCodeV2ToolEvent): Promise<void>;
  after(event: OpenCodeV2ToolEvent): void;
  evaluatePermission(event: OpenCodeV2PermissionEvent): Promise<void>;
  reload(): Promise<void>;
  sessionDeleted(sessionID: string): void;
};

export function normalizeOpenCodeV2ToolName(tool: string): string {
  return tool === "shell" ? "bash" : tool;
}

/** Build the policy lifecycle from native V2 tool and permission events. */
export async function createOpenCodeV2PolicyRuntime(
  dependencies: OpenCodeV2PluginDependencies,
  context: Pick<OpenCodeV2Context, "location" | "agent" | "session">,
): Promise<OpenCodeV2PolicyRuntime> {
  await initBundledBashParser(import.meta.url);
  const cwd = context.location.directory;
  const environment = dependencies.environment ?? process.env;
  const runtime = createPolicyRuntimeReloader(
    dependencies.loadRuntime ?? ((directory: string) => loadPolicyRuntime(directory, environment)),
    dependencies.runtime === undefined ? undefined : Promise.resolve(dependencies.runtime),
  );
  await runtime.ensure(cwd);
  const executableFilesystem = dependencies.executableFilesystem ?? nodeExecutableFilesystem;
  const evaluate =
    dependencies.evaluatePolicies ??
    ((
      loaded: LoadedPolicyRuntime,
      source: string,
      policyContext?: { readonly cwd?: string; readonly executableFilesystem?: ExecutableFilesystem },
    ) => evaluateLoadedPolicies(loaded, source, completePolicyInitialEnvironment(environment), policyContext));
  const preflights = createOpenCodeBashPreflights();
  // OpenCode has no permission dialog of its own, so it forwards deferred
  // nested prompts to a root harness and never claims the root endpoint.
  const promptRelay = await createPermissionPromptRelay({ disableServer: true, environment });
  let poisoned: string | undefined;
  setJudgeProvider(buildOpenCodeJudgeProvider());

  const evaluateCommand = async (source: string, event: OpenCodeV2ToolEvent, workdir: string) => {
    const permissionContext: OpenCodeFilePermissionContext = {
      directory: cwd,
      ...(context.location.worktree === undefined ? {} : { worktree: context.location.worktree }),
      sessionID: event.sessionID,
      callID: event.id,
    };
    return checkBashFilePermissions(
      evaluate(runtime.current()!, source, { cwd: workdir, executableFilesystem }),
      dependencies.filePermissions?.(permissionContext) ??
        createOpenCodeFilePermissions(v2PermissionClient(context), permissionContext),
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
      const tool = normalizeOpenCodeV2ToolName(event.tool);
      if (tool === "read" && isSecretPath(String(args.filePath ?? args.file_path ?? args.path ?? ""))) {
        throw new Error(`Blocked by safety policy: ${SECRET_BLOCK_MESSAGE}`);
      }
      if (tool !== "bash") {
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
      try {
        if (shouldInvokeJudge(source)) {
          const verdict = await invokeJudge(source);
          if (verdict && !verdict.safe) {
            throw new Error(`Blocked by safety policy: ${verdict.reasoning}`);
          }
        }
      } catch (error) {
        preflights.discard(token);
        throw error;
      }
      preflights.complete(token, result);
    },
    after(event) {
      if (normalizeOpenCodeV2ToolName(event.tool) === "bash") {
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
  command: OpenCodeV2Context["command"],
  reloadPolicies: () => Promise<void>,
): Promise<OpenCodeV2Registration> {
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
  async setup(context: OpenCodeV2Context, dependencies: OpenCodeV2PluginDependencies = {}) {
    const policy = await createOpenCodeV2PolicyRuntime(dependencies, context);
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

async function consumeEvents(events: AsyncIterable<unknown>, policy: OpenCodeV2PolicyRuntime): Promise<void> {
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

function v2PermissionClient(
  context: Pick<OpenCodeV2Context, "location" | "agent" | "session">,
): OpenCodePermissionClient {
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

type JudgeOptions = {
  readonly apiKey: string;
  readonly model?: string;
  readonly baseUrl?: string;
};

export function buildOpenCodeJudgeProvider(): JudgeProvider | null {
  if (process.env.ANTHROPIC_API_KEY) {
    return createAnthropicJudge({ apiKey: process.env.ANTHROPIC_API_KEY });
  }
  if (process.env.OPENAI_API_KEY) {
    return createOpenAIJudge({ apiKey: process.env.OPENAI_API_KEY });
  }
  return null;
}

export function createAnthropicJudge(options: JudgeOptions): JudgeProvider {
  const baseUrl = options.baseUrl ?? process.env.ANTHROPIC_BASE_URL ?? "https://api.anthropic.com/v1";
  const hasAuthToken = Boolean(process.env.ANTHROPIC_AUTH_TOKEN);
  return async (command, signal) => {
    try {
      const response = await fetch(`${baseUrl}/messages`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-api-key": options.apiKey,
          "anthropic-version": "2023-06-01",
          ...(hasAuthToken ? { authorization: `Bearer ${options.apiKey}` } : {}),
        },
        body: JSON.stringify({
          model: options.model ?? "claude-haiku-4-5",
          max_tokens: 256,
          system: JUDGE_SYSTEM_PROMPT,
          messages: [{ role: "user", content: buildJudgeUserPrompt(command) }],
        }),
        ...(signal === undefined ? {} : { signal }),
      });
      if (!response.ok) {
        return unavailable(response.status);
      }
      const body = (await response.json()) as { content?: Array<{ type: string; text?: string }> };
      return parseJudgeResponse(
        body.content
          ?.filter((content) => content.type === "text")
          .map((content) => content.text ?? "")
          .join("") ?? "",
      );
    } catch (error) {
      if (error instanceof DOMException && error.name === "AbortError") {
        throw error;
      }
      return judgeError();
    }
  };
}

export function createOpenAIJudge(options: JudgeOptions): JudgeProvider {
  const baseUrl = (options.baseUrl ?? process.env.OPENAI_BASE_URL ?? "https://api.openai.com/v1").replace(/\/$/, "");
  return async (command, signal) => {
    try {
      const response = await fetch(`${baseUrl}/chat/completions`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${options.apiKey}` },
        body: JSON.stringify({
          model: options.model ?? "gpt-4o-mini",
          max_tokens: 256,
          temperature: 0,
          messages: [
            { role: "system", content: JUDGE_SYSTEM_PROMPT },
            { role: "user", content: buildJudgeUserPrompt(command) },
          ],
        }),
        ...(signal === undefined ? {} : { signal }),
      });
      if (!response.ok) {
        return unavailable(response.status);
      }
      const body = (await response.json()) as { choices?: Array<{ message?: { content?: string } }> };
      return parseJudgeResponse(body.choices?.[0]?.message?.content ?? "");
    } catch (error) {
      if (error instanceof DOMException && error.name === "AbortError") {
        throw error;
      }
      return judgeError();
    }
  };
}

function unavailable(status: number) {
  return { safe: true, reasoning: `Judge unavailable (HTTP ${status}); allowing by default`, fromLLM: true };
}

function judgeError() {
  return { safe: true, reasoning: "Judge error; allowing by default", fromLLM: true };
}
