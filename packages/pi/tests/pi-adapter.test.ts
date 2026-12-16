import { mkdirSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import type { BashPolicyEvaluation, LoadedPolicyRuntime } from "@safety-core/core";
import { HarnessCore } from "@safety-core/core";
import { completePolicyInitialEnvironment } from "../../core/src/bash/policy-environment.ts";
import { JUDGE_SYSTEM_PROMPT } from "../../core/src/judge.ts";
import { evaluateLoadedPolicies, loadPolicyRuntime } from "../../core/src/policy/runtime.ts";
import type { ValidatedBashPolicy } from "../../core/src/policy/types.ts";
import {
  createPermissionPromptServer,
  forwardPermissionPrompt,
  SAFETY_CORE_PROMPT_SOCKET,
} from "../../core/src/prompt.ts";
import { BundledBashParser, resolveBundledBashAssets } from "../../core/src/shell.ts";
import { expect } from "../../core/tests/helpers/test-expect.ts";
import type { PiExtensionDependencies } from "../extension.ts";
import { getJudgeVerdict } from "../src/judge-verdicts.ts";

const renderedSettings: Array<{ items: any[]; onChange: (id: string, value: string) => unknown }> = [];
const renderedBashCommands: string[] = [];

const piMocks = {
  "@earendil-works/pi-coding-agent": {
    createBashToolDefinition: () => ({
      renderCall: (args: { command?: string }) => {
        renderedBashCommands.push(args.command ?? "");
        return { render: () => [], invalidate() {} };
      },
    }),
    createBashTool: () => ({
      execute() {},
    }),
    getSettingsListTheme: () => ({}),
  },
  "@earendil-works/pi-tui": {
    Container: class {
      addChild() {}
      render() {
        return [];
      }
      invalidate() {}
    },
    Text: class {
      constructor(
        private readonly text = "",
        _paddingX = 0,
        _paddingY = 0,
        private readonly background?: (text: string) => string,
      ) {}
      render(width: number) {
        return this.text.split("\n").map((line) => this.background?.(line.padEnd(width)) ?? line.padEnd(width));
      }
      invalidate() {}
    },
    SettingsList: class {
      items: any[];
      onChange: (id: string, value: string) => unknown;
      constructor(
        items: any[],
        _maxVisible: number,
        _theme: unknown,
        onChange: (id: string, value: string) => unknown,
      ) {
        this.items = items;
        this.onChange = onChange;
        renderedSettings.push(this);
      }
      handleInput() {}
    },
  },
  typebox: {
    Type: {
      Object: (value: unknown) => value,
      String: () => ({}),
      Optional: (value: unknown) => value,
      Number: () => ({}),
    },
  },
};

const piExtensionModule = loadPiExtension();

async function loadPiExtension(): Promise<typeof import("../extension.ts")> {
  if (process.versions.bun !== undefined) {
    const { mock } = await import("bun:test");
    for (const [specifier, exports] of Object.entries(piMocks)) {
      mock.module(specifier, () => exports);
    }
    return import("../extension.ts");
  }
  const { default: esmock } = await import("esmock");
  return (await esmock("../extension.ts", piMocks)) as typeof import("../extension.ts");
}

const limits = { maxFunctionDepth: 8, maxNestedScriptDepth: 8, maxSteps: 100, maxWorkItems: 100 };

/**
 * Import the Pi extension with a test-local environment. The adapter reads
 * prompt-relay ownership and inherited policy facts from its environment, so a
 * test must never inherit the harness endpoint that started the test run.
 */
async function importIsolatedPiExtension(): Promise<{
  createPiExtension: (pi: ExtensionAPI, dependencies?: PiExtensionDependencies) => void;
}> {
  const { createPiExtension } = await piExtensionModule;
  return {
    createPiExtension: (pi, dependencies = {}) => createPiExtension(pi, { environment: {}, ...dependencies }),
  };
}

/** A configuration directory whose pi.json carries the given adapter settings. */
function piConfigDirectory(settings?: Record<string, unknown>): string {
  const directory = mkdtempSync(join(tmpdir(), "safety-core-pi-settings-"));
  if (settings !== undefined) {
    writeFileSync(join(directory, "pi.json"), JSON.stringify(settings));
  }
  return directory;
}

const defaultConfigDirectory = piConfigDirectory();
const runtime = {
  config: { bashAnalysis: limits, configDirectory: defaultConfigDirectory },
  policySet: { policies: [], sources: [] },
  limits,
} as unknown as LoadedPolicyRuntime;
const deny: BashPolicyEvaluation = {
  decision: "deny",
  analysis: { complete: true },
  events: [],
  traces: [
    {
      source: { canonicalPath: "/p" },
      layer: "guard",
      event: {} as never,
      decision: { kind: "deny", reason: [{ kind: "literal", value: "generic denial" }] },
    },
  ],
};
const defer: BashPolicyEvaluation = { decision: "defer", analysis: { complete: false }, events: [], traces: [] };

test("OpenCode and Pi distinguish absent, valid, and malformed inherited Bash functions", async () => {
  const parser = await BundledBashParser.create(resolveBundledBashAssets(import.meta.url));
  const { createPolicyRuntime } = await import("../../opencode/index.ts");
  const { openCodeContext, permissionEvent, toolEvent } = await import("../../opencode/tests/opencode-v2-runtime.ts");
  const { createPiExtension } = await importIsolatedPiExtension();
  const permission: ValidatedBashPolicy = {
    source: { canonicalPath: "/policies/helm" },
    layer: "permission",
    select: [],
    evaluate: (event) =>
      event.kind === "invocation" &&
      event.executionTarget === "external-path" &&
      event.executable?.kind === "known" &&
      event.executable.value === "helm" &&
      event.argv[0]?.kind === "known" &&
      event.argv[0].value === "list"
        ? { kind: "allow", reason: [{ kind: "literal", value: "read-only helm" }] }
        : { kind: "ignore" },
  };
  const loaded = { ...runtime, policySet: { policies: [permission], sources: [] } } as LoadedPolicyRuntime;
  const environment: Record<string, string | undefined> = {};
  const opencode = await createPolicyRuntime({ runtime: loaded, environment }, openCodeContext());
  const handlers = new Map<string, Function>();
  createPiExtension(
    {
      on: (name: string, handler: Function) => handlers.set(name, handler),
      registerTool() {},
      registerCommand() {},
      appendEntry() {},
    } as never,
    { runtime: Promise.resolve(loaded), environment },
  );
  for (const [body, allowed] of [
    [undefined, true],
    ["() { gh unsafe; }", false],
    ["invalid body", false],
  ] as const) {
    if (body === undefined) {
      delete environment["BASH_FUNC_helm%%"];
    } else {
      environment["BASH_FUNC_helm%%"] = body;
    }
    expect(
      evaluateLoadedPolicies(loaded, "helm list", completePolicyInitialEnvironment(environment), { parser }).decision,
      body ?? "absent",
    ).toBe(allowed ? "allow" : "defer");
    const event = toolEvent("shell", "session", "helm", { command: "helm list" });
    await opencode.before(event);
    const permissionEventForCall = permissionEvent("session", "helm");
    await opencode.evaluatePermission(permissionEventForCall);
    opencode.after(event);
    expect(permissionEventForCall.effect, body ?? "absent").toBe(allowed ? "allow" : "ask");
    const pi = await handlers.get("tool_call")!(
      { toolName: "bash", toolCallId: "helm", input: { command: "helm list" } },
      {
        cwd: process.cwd(),
        hasUI: true,
        signal: undefined,
        ui: { confirm: async () => false, notify() {} },
      },
    );
    expect(pi, body ?? "absent").toEqual(
      allowed ? undefined : { block: true, reason: "Command requires policy approval" },
    );
  }
});

test("Pi blocks generic denial and prompts only generic defer", async () => {
  const { createPiExtension } = await importIsolatedPiExtension();
  const handlers = new Map<string, Function>();
  createPiExtension(
    {
      on: (name: string, handler: Function) => handlers.set(name, handler),
      registerTool() {},
      registerCommand() {},
      appendEntry() {},
    } as never,
    {
      runtime: Promise.resolve(runtime),
      evaluatePolicies: (_runtime, source) => (source === "deny" ? deny : defer),
    },
  );
  const denied = await handlers.get("tool_call")!(
    { toolName: "bash", toolCallId: "deny", input: { command: "deny" } },
    { ui: { notify() {} } },
  );
  expect(denied).toEqual({ block: true, reason: "generic denial" });
  const deferred = await handlers.get("tool_call")!(
    { toolName: "bash", toolCallId: "defer", input: { command: "defer" } },
    { hasUI: true, signal: undefined, ui: { confirm: async () => false, notify() {} } },
  );
  expect(deferred).toEqual({ block: true, reason: "Command requires policy approval" });
});

test("property: Pi routes 1,024 generated secret-path checks through its injected core", async () => {
  const { createPiExtension } = await importIsolatedPiExtension();
  const handlers = new Map<string, Function>();
  const checked: string[] = [];
  const core = {
    ...new HarnessCore(),
    isSecretPath: (path: string) => {
      checked.push(path);
      return path.startsWith("injected-secret-");
    },
  };
  createPiExtension(
    {
      on: (name: string, handler: Function) => handlers.set(name, handler),
      registerTool() {},
      registerCommand() {},
      appendEntry() {},
    } as never,
    { runtime: Promise.resolve(runtime), core },
  );

  for (let seed = 0; seed < 1_024; seed++) {
    const path = `injected-secret-${seed}.txt`;
    const result = await handlers.get("tool_call")!(
      { toolName: "read", toolCallId: `read-${seed}`, input: { path } },
      { ui: { notify() {} } },
    );
    expect(result, `seed ${seed}`).toMatchObject({ block: true, reason: expect.any(String) });
  }
  expect(checked).toHaveLength(1_024);
  expect(checked[0]).toBe("injected-secret-0.txt");
  expect(checked[1_023]).toBe("injected-secret-1023.txt");
});

test("Pi consumes Bash judge verdicts when rendered, completed, or shut down", async () => {
  const { createPiExtension } = await importIsolatedPiExtension();
  const handlers = new Map<string, Function>();
  let bashTool: { renderCall: Function } | undefined;
  createPiExtension(
    {
      on: (name: string, handler: Function) => handlers.set(name, handler),
      registerTool: (tool: { name: string; renderCall: Function }) => {
        if (tool.name === "bash") {
          bashTool = tool;
        }
      },
      registerCommand() {},
      appendEntry() {},
    } as never,
    { runtime: Promise.resolve(runtime), evaluatePolicies: () => deny },
  );

  await handlers.get("tool_call")!(
    { toolName: "bash", toolCallId: "rendered", input: { command: "deny" } },
    { ui: { notify() {} } },
  );
  bashTool!.renderCall(
    { command: "deny" },
    { italic: (text: string) => text, fg: (_: string, text: string) => text, bold: (text: string) => text },
    { toolCallId: "rendered" },
  );
  expect(renderedBashCommands).toContain("deny");
  expect(getJudgeVerdict("rendered")).toBeUndefined();

  await handlers.get("tool_call")!(
    { toolName: "bash", toolCallId: "completed", input: { command: "deny" } },
    { ui: { notify() {} } },
  );
  handlers.get("tool_result")!({ toolName: "bash", toolCallId: "completed" });
  expect(getJudgeVerdict("completed")).toBeUndefined();

  await handlers.get("tool_call")!(
    { toolName: "bash", toolCallId: "shutdown", input: { command: "deny" } },
    { ui: { notify() {} } },
  );
  handlers.get("session_shutdown")!({});
  expect(getJudgeVerdict("shutdown")).toBeUndefined();
});

test("Pi native judge blocks denials and allows provider failures", async () => {
  const { createPiExtension } = await importIsolatedPiExtension();
  const handlers = new Map<string, Function>();
  const model = { provider: "test", id: "judge" };
  let response: unknown = {
    stopReason: "stop",
    content: [{ type: "text", text: '{"ok":false,"reason":"native judge denied"}' }],
  };
  let failure: unknown;
  let request: { systemPrompt?: string; messages?: Array<{ content?: string }> } | undefined;
  createPiExtension(
    {
      on: (name: string, handler: Function) => handlers.set(name, handler),
      registerTool() {},
      registerCommand() {},
      appendEntry() {},
    } as never,
    {
      runtime: Promise.resolve(runtime),
      environment: { [SAFETY_CORE_PROMPT_SOCKET]: "/existing-prompt-socket" },
      evaluatePolicies: () => ({ ...defer, decision: "allow", analysis: { complete: true } }),
    },
  );
  const context = {
    cwd: "/workspace",
    model,
    modelRegistry: {
      getAvailable: () => [model],
      getAll: () => [model],
      runtime: {
        completeSimple: async (_model: unknown, input: typeof request) => {
          request = input;
          if (failure !== undefined) {
            throw failure;
          }
          return response;
        },
      },
    },
    sessionManager: { getBranch: () => [] },
    ui: { notify() {} },
  };
  await handlers.get("session_start")!({}, context);
  expect(
      handlers.get("tool_call")!(
          {toolName: "bash", toolCallId: "native-deny", input: {command: "true credentials"}},
          context,
      ),
  ).resolves.toEqual({block: true, reason: "native judge denied"});
  expect(request?.systemPrompt).toBe(JUDGE_SYSTEM_PROMPT);
  expect(request?.messages?.[0]?.content).toContain("true credentials");

  response = { stopReason: "error", errorMessage: "provider unavailable", content: [] };
  expect(
      handlers.get("tool_call")!(
          {toolName: "bash", toolCallId: "native-error", input: {command: "true credentials"}},
          context,
      ),
  ).resolves.toBeUndefined();

  const abortError = new DOMException("judge request aborted", "AbortError");
  failure = abortError;
  await expect(
    handlers.get("tool_call")!(
      { toolName: "bash", toolCallId: "native-abort", input: { command: "true credentials" } },
      context,
    ),
  ).rejects.toBe(abortError);
});

test("Pi surfaces and de-duplicates defer reasons in the one-time permission prompt", async () => {
  const { createPiExtension } = await importIsolatedPiExtension();
  const handlers = new Map<string, Function>();
  const deferWithReasons: BashPolicyEvaluation = {
    ...defer,
    traces: [
      {
        source: { canonicalPath: "/a" },
        layer: "permission",
        event: {} as never,
        decision: { kind: "defer", reason: [{ kind: "literal", value: "needs network access" }] },
      },
      {
        source: { canonicalPath: "/b" },
        layer: "permission",
        event: {} as never,
        decision: { kind: "defer", reason: [{ kind: "literal", value: "needs network access" }] },
      },
      {
        source: { canonicalPath: "/c" },
        layer: "permission",
        event: {} as never,
        decision: {
          kind: "defer",
          reason: [
            { kind: "literal", value: "rule " },
            { kind: "value", value: 7 },
          ],
        },
      },
    ],
  };
  const calls: Array<{ title: string; message: string }> = [];
  createPiExtension(
    {
      on: (name: string, handler: Function) => handlers.set(name, handler),
      registerTool() {},
      registerCommand() {},
      appendEntry() {},
    } as never,
    { runtime: Promise.resolve(runtime), evaluatePolicies: () => deferWithReasons },
  );
  const result = await handlers.get("tool_call")!(
    { toolName: "bash", toolCallId: "defer", input: { command: "curl example" } },
    {
      hasUI: true,
      signal: undefined,
      ui: {
        notify() {},
        confirm: async (title: string, message: string) => {
          calls.push({ title, message });
          return false;
        },
      },
    },
  );
  expect(result).toEqual({ block: true, reason: "Command requires policy approval" });
  expect(calls[0]!.title).toBe("Safety permission required");
  expect(calls[0]!.message).toContain("needs network access; rule 7");
  expect(calls[0]!.message.match(/needs network access/g)).toHaveLength(1);
  expect(calls[0]!.message).toContain("Allow it once?");
  expect(calls[0]!.message).toContain("curl example");
});

test("Pi root auto-approves nested deferred permissions when configured", async () => {
  const { createPiExtension } = await importIsolatedPiExtension();
  const handlers = new Map<string, Function>();
  const prompts: string[] = [];
  const environment: Record<string, string | undefined> = {};
  const configured = {
    ...runtime,
    config: {
      ...runtime.config,
      configDirectory: piConfigDirectory({ autoApprove: true, showFullCommand: true }),
    },
  } as LoadedPolicyRuntime;
  createPiExtension(
    {
      on: (name: string, handler: Function) => handlers.set(name, handler),
      registerTool() {},
      registerCommand() {},
      appendEntry() {},
    } as never,
    { runtime: Promise.resolve(configured), environment },
  );
  await handlers.get("session_start")!(
    {},
    {
      cwd: "/workspace",
      hasUI: true,
      model: undefined,
      modelRegistry: { getAvailable: () => [], getAll: () => [] },
      sessionManager: { getBranch: () => [] },
      ui: {
        notify() {},
        confirm: async (_title: string, message: string) => {
          prompts.push(message);
          return false;
        },
      },
    },
  );
  expect(
      forwardPermissionPrompt(
          {title: "Nested permission", message: "nested deferred command"},
          {environment: {[SAFETY_CORE_PROMPT_SOCKET]: environment[SAFETY_CORE_PROMPT_SOCKET]}},
      ),
  ).resolves.toBe(true);
  expect(prompts).toEqual([]);
});

test("property: Pi root applies the latest auto-approve setting to every nested prompt", async () => {
  const { createPiExtension } = await importIsolatedPiExtension();
  const handlers = new Map<string, Function>();
  const environment: Record<string, string | undefined> = {};
  let prompted = 0;
  createPiExtension(
    {
      on: (name: string, handler: Function) => handlers.set(name, handler),
      registerTool() {},
      registerCommand() {},
      appendEntry() {},
    } as never,
    { runtime: Promise.resolve(runtime), environment },
  );
  for (let seed = 0; seed < 1_024; seed++) {
    const autoApprove = seed % 2 === 0;
    await handlers.get("session_start")!(
      {},
      {
        cwd: "/workspace",
        hasUI: true,
        model: undefined,
        modelRegistry: { getAvailable: () => [], getAll: () => [] },
        sessionManager: {
          getBranch: () => [
            {
              type: "custom",
              customType: "safety-core-pi-settings",
              data: { autoApprove, judgeModel: null, showFullCommand: true },
            },
          ],
        },
        ui: {
          notify() {},
          confirm: async () => {
            prompted++;
            return false;
          },
        },
      },
    );
    expect(
        forwardPermissionPrompt(
            {title: `Nested permission ${seed}`, message: `nested deferred command ${seed}`},
            {environment: {[SAFETY_CORE_PROMPT_SOCKET]: environment[SAFETY_CORE_PROMPT_SOCKET]}},
        ),
        `seed ${seed}`,
    ).resolves.toBe(autoApprove);
  }
  expect(prompted).toBe(512);
});

test("Pi synthesizes a defer reason for uncovered invocations and unmodelled constructs", async () => {
  const { createPiExtension } = await importIsolatedPiExtension();
  const uncovered: BashPolicyEvaluation = {
    ...defer,
    analysis: { complete: true },
    events: [{ kind: "invocation", executable: { kind: "known", value: "echo" } } as never],
    traces: [],
  };
  const gap: BashPolicyEvaluation = {
    ...defer,
    analysis: { complete: true },
    events: [{ kind: "execution-gap", reason: "unsupported-shell-redirect" } as never],
    traces: [],
  };
  for (const [evaluation, expected] of [
    [uncovered, "no permission policy covers: echo"],
    [gap, "unmodelled shell construct: unsupported-shell-redirect"],
  ] as const) {
    const handlers = new Map<string, Function>();
    const prompts: string[] = [];
    createPiExtension(
      {
        on: (name: string, handler: Function) => handlers.set(name, handler),
        registerTool() {},
        registerCommand() {},
        appendEntry() {},
      } as never,
      { runtime: Promise.resolve(runtime), evaluatePolicies: () => evaluation },
    );
    await handlers.get("tool_call")!(
      { toolName: "bash", toolCallId: "defer", input: { command: "echo hi" } },
      {
        hasUI: true,
        signal: undefined,
        ui: {
          notify() {},
          confirm: async (_title: string, message: string) => {
            prompts.push(message);
            return false;
          },
        },
      },
    );
    expect(prompts[0], expected).toContain(expected);
  }
});

test("Pi preserves code-policy denial guidance when blocking Bash", async () => {
  const { createPiExtension } = await importIsolatedPiExtension();
  const handlers = new Map<string, Function>();
  const suggestion = "Use the GitHub CLI instead of direct HTTP.";
  const githubDeny: BashPolicyEvaluation = {
    ...deny,
    traces: [
      {
        ...deny.traces[0]!,
        decision: { kind: "deny", reason: [{ kind: "literal", value: suggestion }] },
      },
    ],
  };
  createPiExtension(
    {
      on: (name: string, handler: Function) => handlers.set(name, handler),
      registerTool() {},
      registerCommand() {},
      appendEntry() {},
    } as never,
    { runtime: Promise.resolve(runtime), evaluatePolicies: () => githubDeny },
  );

  expect(
      handlers.get("tool_call")!(
          {toolName: "bash", toolCallId: "github", input: {command: "curl https://raw.githubusercontent.com/ignored"}},
          {
            cwd: "/workspace", ui: {
              notify() {
              }
            }
          },
      ),
  ).resolves.toEqual({block: true, reason: suggestion});
});

test("Pi supplies tool cwd and an explicit executable resolver", async () => {
  const { createPiExtension } = await importIsolatedPiExtension();
  const handlers = new Map<string, Function>();
  let context: { readonly cwd?: string; readonly executableFilesystem?: unknown } | undefined;
  createPiExtension(
    {
      on: (name: string, handler: Function) => handlers.set(name, handler),
      registerTool() {},
      registerCommand() {},
      appendEntry() {},
    } as never,
    {
      runtime: Promise.resolve(runtime),
      evaluatePolicies: (_runtime, _source, value) => {
        context = value;
        return defer;
      },
    },
  );
  await handlers.get("tool_call")!(
    { toolName: "bash", toolCallId: "cwd", input: { command: "id" } },
    { cwd: "/workspace", ui: { notify() {} } },
  );
  expect(context).toMatchObject({ cwd: "/workspace", executableFilesystem: expect.any(Object) });
});

test("Pi supplies inherited environment values to a real DSL permission policy", async () => {
  const { createPiExtension } = await importIsolatedPiExtension();
  const root = mkdtempSync(join(tmpdir(), "safety-core-pi-environment-"));
  const home = join(root, "home");
  const policy = join(root, "environment.policy.json");
  mkdirSync(join(home, "safety-core"), { recursive: true });
  writeFileSync(policy, JSON.stringify(environmentPermissionPolicy()));
  writeFileSync(
    join(home, "safety-core", "config.json"),
    JSON.stringify({ version: 1, policies: [policy], projectPolicies: { mode: "disabled" }, bashAnalysis: limits }),
  );
  const loaded = await loadPolicyRuntime(root, { SAFETY_CORE_CONFIG_HOME: home });
  const environment: Record<string, string | undefined> = { CANARY_INHERITED: "exact-pi-inherited-value" };
  const handlers = new Map<string, Function>();
  createPiExtension(
    {
      on: (name: string, handler: Function) => handlers.set(name, handler),
      registerTool() {},
      registerCommand() {},
      appendEntry() {},
    } as never,
    { runtime: Promise.resolve(loaded), environment },
  );
  await handlers.get("session_start")!({}, { cwd: root });
  expect(
      handlers.get("tool_call")!(
          {toolName: "bash", toolCallId: "environment", input: {command: "printf canary"}},
          {
            cwd: root, ui: {
              notify() {
              }
            }
          },
      ),
  ).resolves.toBeUndefined();
});

test("Pi propagates policy startup failure and no active session can evaluate afterward", async () => {
  const { createPiExtension } = await importIsolatedPiExtension();
  const handlers = new Map<string, Function>();
  let evaluations = 0;
  const startupFailure = Promise.reject(new Error("startup failure"));
  void startupFailure.catch(() => {});
  createPiExtension(
    {
      on: (name: string, handler: Function) => handlers.set(name, handler),
      registerTool() {},
      registerCommand() {},
      appendEntry() {},
    } as never,
    {
      runtime: startupFailure,
      evaluatePolicies: () => {
        evaluations++;
        return defer;
      },
    },
  );
  expect(handlers.get("session_start")!({}, {cwd: "/project"})).rejects.toThrow(
      "Safety policy failed: startup failure",
  );
  const result = await handlers.get("tool_call")!(
    { toolName: "bash", toolCallId: "failed", input: { command: "id" } },
    { ui: { notify() {} } },
  );
  expect(result).toMatchObject({ block: true, reason: "Safety policy failed: startup failure" });
  expect(evaluations).toBe(0);
});

test("Pi persists poison after an evaluation exception without re-evaluating", async () => {
  const { createPiExtension } = await importIsolatedPiExtension();
  const handlers = new Map<string, Function>();
  let calls = 0;
  createPiExtension(
    {
      on: (name: string, handler: Function) => handlers.set(name, handler),
      registerTool() {},
      registerCommand() {},
      appendEntry() {},
    } as never,
    {
      runtime: Promise.resolve(runtime),
      evaluatePolicies: () => {
        calls++;
        throw new Error("evaluation failure");
      },
    },
  );
  const context = { cwd: "/project", ui: { notify() {} } };
  const first = await handlers.get("tool_call")!(
    { toolName: "bash", toolCallId: "first", input: { command: "id" } },
    context,
  );
  const second = await handlers.get("tool_call")!(
    { toolName: "bash", toolCallId: "second", input: { command: "id" } },
    context,
  );
  expect(first).toEqual({ block: true, reason: "Safety policy failed: evaluation failure" });
  expect(second).toEqual({ block: true, reason: "Safety policy failed: evaluation failure" });
  expect(calls).toBe(1);
});

test("Pi loads its immutable runtime from the session project cwd", async () => {
  const { createPiExtension } = await importIsolatedPiExtension();
  const root = mkdtempSync(join(tmpdir(), "safety-core-pi-project-"));
  const home = join(root, "home");
  const project = join(root, "project");
  const policy = join(root, "allow.policy.mjs");
  const projectPolicy = join(project, "project.policy.json");
  mkdirSync(join(home, "safety-core"), { recursive: true });
  mkdirSync(join(project, ".safety-core"), { recursive: true });
  writeFileSync(
    policy,
    `export default Object.freeze({ apiVersion: 1, layer: "permission", select: Object.freeze([]), evaluate: () => ({ kind: "ignore" }) });\n`,
  );
  writeFileSync(
    join(home, "safety-core", "config.json"),
    JSON.stringify({ version: 1, policies: [policy], projectPolicies: { mode: "all" }, bashAnalysis: limits }),
  );
  writeFileSync(
    join(project, ".safety-core", "config.json"),
    JSON.stringify({ version: 1, policies: ["project.policy.json"] }),
  );
  writeFileSync(
    projectPolicy,
    JSON.stringify({
      language: "safety-core/bash-policy-v1",
      layer: "permission",
      select: [{ kind: "invocation" }],
      registers: {},
      start: "start",
      states: {
        start: { cases: [], default: { decision: "ignore" }, end: { decision: "allow", reason: ["project allow"] } },
      },
    }),
  );
  const handlers = new Map<string, Function>();
  let loadedCwd: string | undefined;
  let loadedRuntime: LoadedPolicyRuntime | undefined;
  createPiExtension(
    {
      on: (name: string, handler: Function) => handlers.set(name, handler),
      registerTool() {},
      registerCommand() {},
      appendEntry() {},
    } as never,
    {
      loadRuntime: async (cwd) => {
        loadedCwd = cwd;
        loadedRuntime = await loadPolicyRuntime(cwd, { SAFETY_CORE_CONFIG_HOME: home });
        return loadedRuntime;
      },
    },
  );
  await handlers.get("session_start")!({}, { cwd: project });
  expect(loadedCwd).toBe(project);
  expect(loadedRuntime!.policySet.sources.map((source) => source.canonicalPath)).toContain(projectPolicy);
});

test("Pi settings put judge selection in a submenu and auto-approve only policy defers", async () => {
  const { createPiExtension } = await importIsolatedPiExtension();
  const handlers = new Map<string, Function>();
  const commands = new Map<string, { handler: Function }>();
  const entries: unknown[] = [];
  const notifications: Array<{ message: string; level: string }> = [];
  let reloads = 0;
  renderedSettings.length = 0;
  createPiExtension(
    {
      on: (name: string, handler: Function) => handlers.set(name, handler),
      registerTool() {},
      registerCommand: (name: string, command: { handler: Function }) => commands.set(name, command),
      appendEntry: (type: string, data: unknown) => entries.push({ type: "custom", customType: type, data }),
    } as never,
    {
      runtime: Promise.resolve(runtime),
      loadRuntime: async () => {
        reloads++;
        return runtime;
      },
      evaluatePolicies: (_runtime, source) => (source === "deny" ? deny : defer),
    },
  );
  const context = {
    cwd: "/workspace",
    mode: "tui",
    hasUI: true,
    signal: undefined,
    ui: {
      custom: async (factory: Function) =>
        factory(
          { requestRender() {} },
          { fg: (_name: string, value: string) => value, bold: (value: string) => value },
          {},
          () => {},
        ),
      notify: (message: string, level: string) => notifications.push({ message, level }),
      confirm: async () => {
        throw new Error("auto-approve must not prompt");
      },
    },
    modelRegistry: { getAvailable: () => [], getAll: () => [] },
    sessionManager: { getBranch: () => entries },
  };
  await commands.get("safety-core")!.handler("", context);
  const root = renderedSettings[0]!;
  expect(root.items.map((item) => item.id)).toEqual(["auto-approve", "show-full-command", "judge", "reload-policies"]);
  expect(root.items[2]!.submenu).toBeInstanceOf(Function);
  const judge = root.items[2]!.submenu("active model", () => {});
  expect((judge as { items: Array<{ id: string }> }).items.map((item) => item.id)).toEqual(["judge-model"]);

  await root.onChange("auto-approve", "enabled");
  expect(entries).toEqual([
    {
      type: "custom",
      customType: "safety-core-pi-settings",
      data: { autoApprove: true, judgeModel: null, showFullCommand: true },
    },
  ]);
  await root.onChange("show-full-command", "disabled");
  expect(entries[1]).toEqual({
    type: "custom",
    customType: "safety-core-pi-settings",
    data: { autoApprove: true, judgeModel: null, showFullCommand: false },
  });
  expect(
      handlers.get("tool_call")!({toolName: "bash", toolCallId: "defer", input: {command: "defer"}}, context),
  ).resolves.toBeUndefined();
  expect(
      handlers.get("tool_call")!({toolName: "bash", toolCallId: "deny", input: {command: "deny"}}, context),
  ).resolves.toEqual({block: true, reason: "generic denial"});

  await root.onChange("reload-policies", "reload");
  expect(reloads).toBe(1);
  expect(notifications).toContainEqual({ message: "Safety policies reloaded", level: "info" });
});

test("Pi exposes policy reload only through its TUI settings command", async () => {
  const { createPiExtension } = await importIsolatedPiExtension();
  const commands = new Map<string, { handler: Function }>();
  const tools: string[] = [];
  let reloads = 0;
  createPiExtension(
    {
      on() {},
      registerTool: (tool: { name: string }) => tools.push(tool.name),
      registerCommand: (name: string, command: { handler: Function }) => commands.set(name, command),
      appendEntry() {},
    } as never,
    {
      runtime: Promise.resolve(runtime),
      loadRuntime: async () => {
        reloads++;
        return runtime;
      },
    },
  );

  expect(tools).toEqual(["bash"]);
  await commands.get("safety-core")!.handler("", { cwd: "/workspace", mode: "json", ui: { notify() {} } });
  expect(reloads).toBe(0);
});

test("property: Pi session settings use the latest valid branch entry across 1,024 histories", async () => {
  const { resolvePiSessionSettings } = await import("../extension.ts");
  for (let seed = 0; seed < 1_024; seed++) {
    const entries: unknown[] = [
      { type: "custom", customType: "other", data: { autoApprove: true, judgeModel: "ignored" } },
    ];
    let expected: { autoApprove: boolean; judgeModel: string | undefined; showFullCommand: boolean } = {
      autoApprove: false,
      judgeModel: "configured/model",
      showFullCommand: true,
    };
    for (let index = 0; index < 1 + (seed % 16); index++) {
      if ((seed + index) % 5 === 0) {
        entries.push({
          type: "custom",
          customType: "safety-core-pi-settings",
          data: { autoApprove: "invalid", judgeModel: null },
        });
        continue;
      }
      if ((seed + index) % 7 === 0) {
        entries.push({
          type: "custom",
          customType: "safety-core-pi-settings",
          data: { autoApprove: true, judgeModel: null, showFullCommand: "invalid" },
        });
        continue;
      }
      expected = {
        autoApprove: (seed + index) % 2 === 0,
        judgeModel: (seed + index) % 3 === 0 ? undefined : `provider/model-${seed}-${index}`,
        showFullCommand: (seed + index) % 2 === 1,
      };
      entries.push({
        type: "custom",
        customType: "safety-core-pi-settings",
        data: {
          autoApprove: expected.autoApprove,
          judgeModel: expected.judgeModel ?? null,
          showFullCommand: expected.showFullCommand,
        },
      });
    }
    expect(
      resolvePiSessionSettings(entries, { autoApprove: false, judgeModel: "configured/model", showFullCommand: true }),
      `seed ${seed}`,
    ).toEqual(expected);
  }
});

test("Pi permission prompt shows the full command unless disabled", async () => {
  const { createPiExtension } = await importIsolatedPiExtension();
  const command = "printf '%s\\n' one\ntwo";
  for (const showFullCommand of [true, false]) {
    const handlers = new Map<string, Function>();
    const calls: Array<{ title: string; message: string }> = [];
    const configured = {
      ...runtime,
      config: {
        ...runtime.config,
        configDirectory: piConfigDirectory({ autoApprove: false, showFullCommand }),
      },
    } as LoadedPolicyRuntime;
    createPiExtension(
      {
        on: (name: string, handler: Function) => handlers.set(name, handler),
        registerTool() {},
        registerCommand() {},
        appendEntry() {},
      } as never,
      {
        runtime: Promise.resolve(configured),
        evaluatePolicies: (_runtime, source) => (source === "deny" ? deny : defer),
      },
    );
    await handlers.get("session_start")!(
      {},
      {
        cwd: "/workspace",
        model: undefined,
        modelRegistry: { getAvailable: () => [], getAll: () => [] },
        sessionManager: { getBranch: () => [] },
      },
    );
    const result = await handlers.get("tool_call")!(
      { toolName: "bash", toolCallId: "defer", input: { command } },
      {
        cwd: "/workspace",
        hasUI: true,
        signal: undefined,
        ui: {
          notify() {},
          confirm: async (title: string, message: string) => {
            calls.push({ title, message });
            return false;
          },
        },
      },
    );
    expect(result).toEqual({ block: true, reason: "Command requires policy approval" });
    expect(calls).toHaveLength(1);
    expect(calls[0]!.title).toBe("Safety permission required");
    if (showFullCommand) {
      expect(calls[0]!.message).toContain(command);
      expect(calls[0]!.message).toContain("Allow it once?");
    } else {
      expect(calls[0]!.message).toBe("The configured policy could not fully authorize this command. Allow it once?");
    }
  }
});

test("Pi root serves nested permission prompts through the endpoint it exports", async () => {
  const { createPiExtension } = await importIsolatedPiExtension();
  const handlers = new Map<string, Function>();
  const environment: Record<string, string | undefined> = {};
  const prompts: Array<{ title: string; message: string }> = [];
  createPiExtension(
    {
      on: (name: string, handler: Function) => handlers.set(name, handler),
      registerTool() {},
      registerCommand() {},
      appendEntry() {},
    } as never,
    { runtime: Promise.resolve(runtime), environment },
  );
  await handlers.get("session_start")!(
    {},
    {
      cwd: "/workspace",
      hasUI: true,
      signal: undefined,
      model: undefined,
      modelRegistry: { getAvailable: () => [], getAll: () => [] },
      sessionManager: { getBranch: () => [] },
      ui: {
        notify() {},
        confirm: async (title: string, message: string) => {
          prompts.push({ title, message });
          return true;
        },
      },
    },
  );
  expect(environment[SAFETY_CORE_PROMPT_SOCKET]).toEqual(expect.any(String));
  expect(
      forwardPermissionPrompt(
          {title: "Nested permission", message: "nested OpenCode command"},
          {environment: {[SAFETY_CORE_PROMPT_SOCKET]: environment[SAFETY_CORE_PROMPT_SOCKET]}},
      ),
  ).resolves.toBe(true);
  expect(prompts).toEqual([{ title: "Nested permission", message: "nested OpenCode command" }]);
});

test("Pi keeps an inherited prompt endpoint instead of claiming its own", async () => {
  const { createPiExtension } = await importIsolatedPiExtension();
  const root = await createPermissionPromptServer(async () => true);
  const environment: Record<string, string | undefined> = { [SAFETY_CORE_PROMPT_SOCKET]: root.path };
  try {
    const handlers = new Map<string, Function>();
    createPiExtension(
      {
        on: (name: string, handler: Function) => handlers.set(name, handler),
        registerTool() {},
        registerCommand() {},
        appendEntry() {},
      } as never,
      { runtime: Promise.resolve(runtime), environment },
    );
    await handlers.get("session_start")!(
      {},
      {
        cwd: "/workspace",
        hasUI: true,
        model: undefined,
        modelRegistry: { getAvailable: () => [], getAll: () => [] },
        sessionManager: { getBranch: () => [] },
        ui: { notify() {}, confirm: async () => false },
      },
    );
    expect(environment[SAFETY_CORE_PROMPT_SOCKET]).toBe(root.path);
    expect(
        forwardPermissionPrompt(
            {title: "Nested permission", message: "inherited endpoint"},
            {environment: {[SAFETY_CORE_PROMPT_SOCKET]: root.path}},
        ),
    ).resolves.toBe(true);
  } finally {
    await root.close();
  }
});

test("property: Pi prompt embeds the exact command only when display is enabled", async () => {
  const { permissionPromptMessage } = await import("../extension.ts");
  for (let seed = 0; seed < 1_024; seed++) {
    const command = `printf '%s\\n' line-${seed}\n${"x".repeat(seed % 40)}`;
    expect(permissionPromptMessage(command, true), `seed ${seed}`).toContain(command);
    expect(permissionPromptMessage(command, false), `seed ${seed}`).toBe(
      "The configured policy could not fully authorize this command. Allow it once?",
    );
    expect(permissionPromptMessage(command, false, `reason ${seed}`), `seed ${seed}`).toBe(
      `The configured policy could not fully authorize this command: reason ${seed} Allow it once?`,
    );
    expect(permissionPromptMessage(command, true, `reason ${seed}`), `seed ${seed}`).toContain(`reason ${seed}`);
  }
});

test("Pi permission prompt keeps command details distinct and shows centered scroll availability", async () => {
  const { createPiExtension } = await importIsolatedPiExtension();
  const handlers = new Map<string, Function>();
  const rendered: string[][] = [];
  const customOptions: unknown[] = [];
  createPiExtension(
    {
      on: (name: string, handler: Function) => handlers.set(name, handler),
      registerTool() {},
      registerCommand() {},
      appendEntry() {},
    } as never,
    { runtime: Promise.resolve(runtime), evaluatePolicies: () => defer },
  );
  const longLine = `printf ${"x".repeat(200)}`;
  const command = Array.from({ length: 14 }, (_value, index) => (index === 3 ? longLine : `printf line-${index}`)).join(
    "\n",
  );
  const result = await handlers.get("tool_call")!(
    { toolName: "bash", toolCallId: "defer", input: { command } },
    {
      cwd: "/workspace",
      mode: "tui",
      hasUI: true,
      signal: undefined,
      ui: {
        notify() {},
        confirm: async () => false,
        custom: async (factory: Function, options: unknown) => {
          customOptions.push(options);
          const component = factory(
            { requestRender() {} },
            {
              fg: (_color: string, text: string) => text,
              bg: (color: string, text: string) => `<${color}>${text}</${color}>`,
              bold: (text: string) => text,
            },
            {
              matches: (data: string, binding: string) =>
                (binding === "tui.select.down" && data === "configured-down") ||
                (binding === "tui.select.up" && data === "configured-up") ||
                (binding === "tui.select.pageUp" && data === "configured-page-up") ||
                (binding === "tui.select.pageDown" && data === "configured-page-down"),
            },
            () => {},
          );
          rendered.push(component.render(80));
          component.handleInput("configured-down");
          rendered.push(component.render(80));
          component.handleInput("n");
          return false;
        },
      },
    },
  );
  expect(result).toEqual({ block: true, reason: "Command requires policy approval" });
  expect(customOptions).toEqual([undefined]);
  expect(rendered[0]!.join("\n")).toContain("<toolPendingBg>Command");
  const downIndicator = rendered[0]!.find((line) => line.includes("⬇️ more ⬇️"))!;
  const upIndicator = rendered[1]!.find((line) => line.includes("⬆️ more ⬆️"))!;
  expect(downIndicator).toContain("⬇️ more ⬇️");
  expect(upIndicator).toContain("⬆️ more ⬆️");
  expect(rendered[0]!.join("\n")).toContain(longLine);
  expect(rendered[0]).toHaveLength(rendered[1]!.length);
  expect(rendered[0]!.every((line) => line.startsWith("<customMessageBg>"))).toBe(true);
  expect(rendered[1]!.every((line) => line.startsWith("<customMessageBg>"))).toBe(true);
});

test("property: Pi permission prompt scroll state remains bounded for every action", async () => {
  const { nextPermissionPromptScrollTop, permissionPromptScrollState } = await import("../extension.ts");
  for (let seed = 0; seed < 1_024; seed++) {
    const contentHeight = seed % 193;
    const viewportHeight = (seed % 17) + 1;
    const initial = seed * 13 - 1_000;
    const state = permissionPromptScrollState(contentHeight, initial, viewportHeight);
    expect(state.scrollTop, `seed ${seed}`).toBeGreaterThanOrEqual(0);
    expect(state.scrollTop, `seed ${seed}`).toBeLessThanOrEqual(state.maxScrollTop);
    expect(state.canScrollUp, `seed ${seed}`).toBe(state.scrollTop > 0);
    expect(state.canScrollDown, `seed ${seed}`).toBe(state.scrollTop < state.maxScrollTop);
    for (const action of ["up", "down", "page-up", "page-down", "start", "end"] as const) {
      const next = nextPermissionPromptScrollTop(state, action);
      expect(next, `${action}, seed ${seed}`).toBeGreaterThanOrEqual(0);
      expect(next, `${action}, seed ${seed}`).toBeLessThanOrEqual(state.maxScrollTop);
    }
  }
});

test("Pi settings tolerate entries written before the command-display option existed", async () => {
  const { resolvePiSessionSettings } = await import("../extension.ts");
  const entries = [
    { type: "custom", customType: "safety-core-pi-settings", data: { autoApprove: true, judgeModel: null } },
  ];
  expect(resolvePiSessionSettings(entries, { autoApprove: false, showFullCommand: false })).toEqual({
    autoApprove: true,
    judgeModel: undefined,
    showFullCommand: false,
  });
  expect(resolvePiSessionSettings(entries, { autoApprove: false, showFullCommand: true })).toEqual({
    autoApprove: true,
    judgeModel: undefined,
    showFullCommand: true,
  });
});

test("Pi persists showFullCommand to a writable settings file without notifying", async () => {
  const { createPiExtension } = await importIsolatedPiExtension();
  const home = mkdtempSync(join(tmpdir(), "safety-core-pi-persist-"));
  mkdirSync(join(home, "safety-core"), { recursive: true });
  const configPath = join(home, "safety-core", "config.json");
  const piConfigPath = join(home, "safety-core", "pi.json");
  writeFileSync(
    configPath,
    JSON.stringify({
      version: 1,
      policies: [],
      projectPolicies: { mode: "disabled" },
      bashAnalysis: limits,
    }),
  );
  writeFileSync(piConfigPath, JSON.stringify({ autoApprove: false, showFullCommand: true }));
  const sharedBefore = readFileSync(configPath, "utf8");
  const configured = {
    ...runtime,
    config: { ...runtime.config, path: configPath, configDirectory: join(home, "safety-core") },
  } as LoadedPolicyRuntime;
  const commands = new Map<string, { handler: Function }>();
  const entries: unknown[] = [];
  const notifications: unknown[] = [];
  renderedSettings.length = 0;
  createPiExtension(
    {
      on() {},
      registerTool() {},
      registerCommand: (name: string, command: { handler: Function }) => commands.set(name, command),
      appendEntry: (type: string, data: unknown) => entries.push({ type: "custom", customType: type, data }),
    } as never,
    { runtime: Promise.resolve(configured) },
  );
  const context = {
    cwd: "/workspace",
    mode: "tui",
    hasUI: true,
    signal: undefined,
    ui: {
      custom: async (factory: Function) => {
        let result: boolean | undefined;
        const component = factory(
          { requestRender() {} },
          {
            fg: (_name: string, value: string) => value,
            bg: (_name: string, value: string) => value,
            bold: (value: string) => value,
          },
          {},
          (value: boolean) => (result = value),
        );
        component.handleInput?.("n");
        return result;
      },
      notify: (message: string, level: string) => notifications.push({ message, level }),
      confirm: async () => false,
    },
    modelRegistry: { getAvailable: () => [], getAll: () => [] },
    sessionManager: { getBranch: () => entries },
  };
  await commands.get("safety-core")!.handler("", context);
  await renderedSettings[0]!.onChange("show-full-command", "disabled");
  expect(JSON.parse(readFileSync(piConfigPath, "utf8")).showFullCommand).toBe(false);
  expect(readFileSync(configPath, "utf8")).toBe(sharedBefore);
  expect(notifications).toEqual([]);
});

test("Pi keeps showFullCommand runtime-only when the settings file is not writable", async () => {
  const { createPiExtension } = await importIsolatedPiExtension();
  const home = mkdtempSync(join(tmpdir(), "safety-core-pi-readonly-"));
  const target = join(home, "managed-pi.json");
  mkdirSync(join(home, "safety-core"), { recursive: true });
  const configPath = join(home, "safety-core", "config.json");
  writeFileSync(
    configPath,
    JSON.stringify({
      version: 1,
      policies: [],
      projectPolicies: { mode: "disabled" },
      bashAnalysis: limits,
    }),
  );
  writeFileSync(target, JSON.stringify({ autoApprove: false, showFullCommand: true }));
  symlinkSync(target, join(home, "safety-core", "pi.json"));
  const configured = {
    ...runtime,
    config: { ...runtime.config, path: configPath, configDirectory: join(home, "safety-core") },
  } as LoadedPolicyRuntime;
  const commands = new Map<string, { handler: Function }>();
  const handlers = new Map<string, Function>();
  const entries: unknown[] = [];
  const notifications: unknown[] = [];
  const prompts: string[] = [];
  renderedSettings.length = 0;
  createPiExtension(
    {
      on: (name: string, handler: Function) => handlers.set(name, handler),
      registerTool() {},
      registerCommand: (name: string, command: { handler: Function }) => commands.set(name, command),
      appendEntry: (type: string, data: unknown) => entries.push({ type: "custom", customType: type, data }),
    } as never,
    {
      runtime: Promise.resolve(configured),
      evaluatePolicies: (_runtime, source) => (source === "deny" ? deny : defer),
    },
  );
  const context = {
    cwd: "/workspace",
    mode: "tui",
    hasUI: true,
    signal: undefined,
    ui: {
      custom: async (factory: Function) =>
        factory(
          { requestRender() {} },
          { fg: (_name: string, value: string) => value, bold: (value: string) => value },
          {},
          () => {},
        ),
      notify: (message: string, level: string) => notifications.push({ message, level }),
      confirm: async (_title: string, message: string) => {
        prompts.push(message);
        return false;
      },
    },
    modelRegistry: { getAvailable: () => [], getAll: () => [] },
    sessionManager: { getBranch: () => entries },
  };
  await commands.get("safety-core")!.handler("", context);
  await renderedSettings[0]!.onChange("show-full-command", "disabled");

  expect(JSON.parse(readFileSync(target, "utf8")).showFullCommand).toBe(true);
  expect(entries.at(-1)).toMatchObject({ data: { showFullCommand: false } });
  expect(notifications).toEqual([]);
  await handlers.get("tool_call")!(
    { toolName: "bash", toolCallId: "defer", input: { command: "printf hello" } },
    context,
  );
  expect(prompts).toEqual([]);
});

function environmentPermissionPolicy(): Record<string, unknown> {
  return {
    language: "safety-core/bash-policy-v1",
    layer: "permission",
    select: [{ kind: "invocation" }],
    registers: {},
    folds: {},
    options: {},
    fragments: {},
    start: "start",
    states: {
      start: {
        cases: [
          {
            when: { call: "environmentIsKnown", args: [{ call: "environmentLookup", args: ["CANARY_INHERITED"] }] },
            action: { decision: "allow", reason: ["inherited environment canary"] },
          },
        ],
        default: { decision: "defer" },
        end: { decision: "defer" },
      },
    },
  };
}
