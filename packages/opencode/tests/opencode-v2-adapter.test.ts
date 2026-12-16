import { test } from "node:test";
import { expect } from "../../core/tests/helpers/test-expect.ts";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { BashPolicyEvaluation, IHarnessCore, JudgeVerdict, LoadedPolicyRuntime } from "@safety-core/core";
import { HarnessCore } from "@safety-core/core";
import { loadPolicyRuntime } from "../../core/src/policy/runtime.ts";
import {
  createPermissionPromptServer,
  SAFETY_CORE_PROMPT_ROOT_PID,
  SAFETY_CORE_PROMPT_SOCKET,
} from "../../core/src/prompt.ts";
import OpenCodeV2Plugin, {
  blockReason,
  createPolicyRuntime,
  type PermissionEvent,
  registerOpenCodeV2ReloadCommand,
} from "../index.ts";
import { OPENCODE_POLICY_RELOAD_COMMAND } from "../src/reload.ts";
import { createOpenCodeTestRuntime, openCodeContext, permissionEvent, toolEvent } from "./opencode-v2-runtime.ts";

const limits = { maxFunctionDepth: 8, maxNestedScriptDepth: 8, maxSteps: 100, maxWorkItems: 100 };
const runtime = {
  config: { bashAnalysis: limits },
  policySet: { policies: [], sources: [] },
  limits,
} as unknown as LoadedPolicyRuntime;
const allow: BashPolicyEvaluation = { decision: "allow", analysis: { complete: true }, events: [], traces: [] };
const deny: BashPolicyEvaluation = {
  decision: "deny",
  analysis: { complete: true },
  events: [],
  traces: [
    {
      source: { canonicalPath: "/p/deny" },
      layer: "guard",
      event: {} as never,
      decision: { kind: "deny", reason: [{ kind: "literal", value: "generic denial" }] },
    },
  ],
};
const defer: BashPolicyEvaluation = { decision: "defer", analysis: { complete: false }, events: [], traces: [] };

function createEventChannel() {
  const queue: unknown[] = [];
  let notify: (() => void) | undefined;
  let closed = false;
  let observedSignal: AbortSignal | undefined;
  return {
    get signal() {
      return observedSignal;
    },
    push(event: unknown) {
      queue.push(event);
      notify?.();
      notify = undefined;
    },
    subscribe({ signal }: { readonly signal: AbortSignal }): AsyncIterable<unknown> {
      observedSignal = signal;
      signal.addEventListener("abort", () => {
        closed = true;
        notify?.();
        notify = undefined;
      });
      return {
        [Symbol.asyncIterator]() {
          return {
            async next(): Promise<IteratorResult<unknown>> {
              while (queue.length === 0 && !closed && !signal.aborted) {
                await new Promise<void>((resolve) => {
                  notify = resolve;
                });
              }
              if (queue.length > 0) {
                return { value: queue.shift(), done: false };
              }
              return { value: undefined, done: true };
            },
          };
        },
      };
    },
  };
}

test("OpenCode v2 setup registers hooks, consumes session.deleted events, and disposes cleanly", async () => {
  expect(OpenCodeV2Plugin.id).toBe("safety-core");
  expect(OpenCodeV2Plugin.setup).toBeInstanceOf(Function);

  const configHome = mkdtempSync(join(tmpdir(), "safety-core-opencode-v2-"));
  try {
    mkdirSync(join(configHome, "safety-core"), { recursive: true });
    writeFileSync(
      join(configHome, "safety-core", "config.json"),
      JSON.stringify({
        version: 1,
        policies: [],
        projectPolicies: { mode: "disabled" },
        bashAnalysis: limits,
      }),
    );

    const permissionHooks = new Map<string, (event: PermissionEvent) => Promise<void>>();
    const toolHooks = new Map<string, (event: any) => Promise<void> | void>();
    const disposed: string[] = [];
    const channel = createEventChannel();
    let command: { name: string; execute: (input: unknown) => Promise<void> } | undefined;

    const cleanup = await OpenCodeV2Plugin.setup(
      {
        location: { directory: process.cwd() },
        agent: { list: async () => [] },
        session: { get: async () => ({}), context: async () => [] },
        command: {
          transform: async (callback) => {
            callback({ add: (definition) => (command = definition) });
            return {
              dispose: async () => {
                disposed.push("command");
              },
            };
          },
        },
        tool: {
          hook: async (name, callback) => {
            toolHooks.set(name, callback);
            return {
              dispose: async () => {
                disposed.push(name);
              },
            };
          },
        },
        permission: {
          hook: async (name, callback) => {
            permissionHooks.set(`permission.${name}`, callback);
          },
        },
        event: { subscribe: (options) => channel.subscribe(options) },
      },
      { environment: { SAFETY_CORE_CONFIG_HOME: configHome } },
    );

    expect([...permissionHooks.keys()]).toEqual(["permission.evaluate"]);
    expect([...toolHooks.keys()]).toEqual(["execute.before", "execute.after"]);
    expect(command?.name).toBe(OPENCODE_POLICY_RELOAD_COMMAND);

    const before = toolHooks.get("execute.before")!;
    const evaluatePermission = permissionHooks.get("permission.evaluate")!;

    await expect(before(toolEvent("read", "s1", "r1", { path: ".env" }))).rejects.toThrow("Blocked by safety policy");
    await expect(
      Promise.resolve(before(toolEvent("read", "s1", "r2", { path: "README.md" }))),
    ).resolves.toBeUndefined();
    await expect(Promise.resolve(before(toolEvent("edit", "s1", "e1", { path: ".env" })))).resolves.toBeUndefined();

    await before(toolEvent("shell", "s1", "c1", { command: "printf one" }));
    await before(toolEvent("shell", "s2", "c2", { command: "printf two" }));
    const beforeDelete = permissionEvent("s1", "c1", "allow");
    await evaluatePermission(beforeDelete);
    expect(beforeDelete.effect).toBe("ask");

    channel.push(null);
    channel.push({ type: "session.created", properties: { info: { id: "s1" } } });
    channel.push({ type: "session.deleted", properties: { info: {} } });
    channel.push({ type: "session.deleted", properties: { info: { id: "s1" } } });
    await new Promise((resolve) => setTimeout(resolve, 0));

    const deletedSessionPerm = permissionEvent("s1", "c1", "allow");
    await evaluatePermission(deletedSessionPerm);
    expect(deletedSessionPerm.effect).toBe("allow");

    const survivingSessionPerm = permissionEvent("s2", "c2", "allow");
    await evaluatePermission(survivingSessionPerm);
    expect(survivingSessionPerm.effect).toBe("ask");

    await command!.execute({ untrusted: true });
    await cleanup();
    expect(channel.signal?.aborted).toBe(true);
    expect(disposed.sort()).toEqual(["command", "execute.after", "execute.before"]);
  } finally {
    rmSync(configHome, { force: true, recursive: true });
  }
});

test("OpenCode v2 registers the policy reload command", async () => {
  let registered: { name: string; description?: string; execute: (input: unknown) => Promise<void> } | undefined;
  let disposed = false;
  let reloads = 0;
  const registration = await registerOpenCodeV2ReloadCommand(
    {
      transform: async (callback) => {
        callback({ add: (command) => (registered = command) });
        return {
          dispose: async () => {
            disposed = true;
          },
        };
      },
    },
    async () => {
      reloads++;
    },
  );

  expect(registered).toMatchObject({
    name: OPENCODE_POLICY_RELOAD_COMMAND,
    description: "Reload safety-core policies",
  });
  await registered!.execute({});
  expect(reloads).toBe(1);
  await registration.dispose();
  expect(disposed).toBe(true);
});

test("blockReason formats redirect file denials, diagnostic reason parts, and fallback messages", () => {
  expect(
    blockReason({
      ...deny,
      filePermissionChecks: [
        {
          request: { operation: "write", effect: "truncate", path: "/out", cwd: "/", span: { start: 0, end: 1 } },
          decision: "deny",
        },
      ],
    }),
  ).toBe("Blocked by safety policy: harness denied shell redirect file access");

  expect(
    blockReason({
      decision: "deny",
      analysis: { complete: true },
      events: [],
      traces: [
        {
          source: { canonicalPath: "/p/deny" },
          layer: "guard",
          event: {} as never,
          decision: {
            kind: "deny",
            reason: [
              { kind: "literal", value: "rule " },
              { kind: "value", value: 7 },
            ],
          },
        },
      ],
    }),
  ).toBe("Blocked by safety policy: rule 7");

  expect(blockReason({ decision: "deny", analysis: { complete: true }, events: [], traces: [] })).toBe(
    "Blocked by safety policy: Bash policy denied this command",
  );
});

test("OpenCode checks secret paths across read input keys and ignores unrelated tools", async () => {
  const checked: string[] = [];
  let evaluations = 0;
  const core: IHarnessCore = {
    ...new HarnessCore(),
    isSecretPath: (path: string) => {
      checked.push(path);
      return path.startsWith("secret-");
    },
  };
  const policy = await createOpenCodeTestRuntime({
    runtime,
    core,
    evaluatePolicies: () => {
      evaluations++;
      return allow;
    },
  });

  for (const [id, input, expectedPath] of [
    ["k1", { filePath: "secret-a" }, "secret-a"],
    ["k2", { file_path: "secret-b" }, "secret-b"],
    ["k3", { path: "secret-c" }, "secret-c"],
  ] as const) {
    await expect(policy.before(toolEvent("read", "session", id, input))).rejects.toThrow("Blocked by safety policy");
    expect(checked.at(-1)).toBe(expectedPath);
  }

  await expect(policy.before(toolEvent("read", "session", "safe", { filePath: "README.md" }))).resolves.toBeUndefined();
  expect(checked.at(-1)).toBe("README.md");

  for (const tool of ["edit", "write", "glob"]) {
    const event = toolEvent(tool, "session", tool, { filePath: "secret-ignored" });
    await expect(policy.before(event)).resolves.toBeUndefined();
    policy.after(event);
  }
  expect(checked).toEqual(["secret-a", "secret-b", "secret-c", "README.md"]);
  expect(evaluations).toBe(0);
});

test("OpenCode maps shell and bash permission outcomes and reuses one loaded runtime", async () => {
  let loads = 0;
  const policy = await createOpenCodeTestRuntime({
    loadRuntime: async () => {
      loads++;
      return runtime;
    },
    evaluatePolicies: (_runtime, source) => (source === "allow" ? allow : source === "deny" ? deny : defer),
  });

  for (const [source, expected] of [
    ["allow", "allow"],
    ["deny", "deny"],
    ["defer", "ask"],
  ] as const) {
    const tool = toolEvent("shell", "session", source, { command: source });
    if (source === "deny") {
      await expect(policy.before(tool)).rejects.toThrow("Blocked by safety policy: generic denial");
      const discarded = permissionEvent("session", source, "allow");
      await policy.evaluatePermission(discarded);
      expect(discarded.effect).toBe("ask");
      continue;
    }
    await policy.before(tool);
    const permission = permissionEvent("session", source);
    await policy.evaluatePermission(permission);
    expect(permission.effect).toBe(expected);
    policy.after(tool);
  }

  const bashTool = toolEvent("shell", "session", "bash-action", { command: "allow" });
  await policy.before(bashTool);
  const bashPerm: PermissionEvent = {
    action: "bash",
    sessionID: "session",
    source: { type: "tool", id: "bash-action" },
    effect: "ask",
  };
  await policy.evaluatePermission(bashPerm);
  expect(bashPerm.effect).toBe("allow");
  policy.after(bashTool);

  const editPerm: PermissionEvent = {
    action: "edit",
    sessionID: "session",
    source: { type: "tool", id: "bash-action" },
    effect: "allow",
  };
  await policy.evaluatePermission(editPerm);
  expect(editPerm.effect).toBe("allow");

  const nonToolSourcePerm: PermissionEvent = {
    action: "shell",
    sessionID: "session",
    source: { type: "manual", id: "bash-action" },
    effect: "allow",
  };
  await policy.evaluatePermission(nonToolSourcePerm);
  expect(nonToolSourcePerm.effect).toBe("allow");
  expect(loads).toBe(1);
});

test("OpenCode supplies resolved workdir and executableFilesystem to policy evaluation", async () => {
  const contexts: Array<{ readonly cwd?: string; readonly executableFilesystem?: unknown } | undefined> = [];
  const policy = await createOpenCodeTestRuntime(
    {
      runtime,
      evaluatePolicies: (_runtime, _source, value) => {
        contexts.push(value);
        return defer;
      },
    },
    openCodeContext("/workspace"),
  );

  await policy.before(toolEvent("shell", "session", "default-cwd", { command: "id" }));
  await policy.before(toolEvent("shell", "session", "relative-cwd", { command: "id", workdir: "packages/sub" }));

  expect(contexts).toEqual([
    { cwd: "/workspace", executableFilesystem: expect.any(Object) },
    { cwd: "/workspace/packages/sub", executableFilesystem: expect.any(Object) },
  ]);
});

test("OpenCode invokes the LLM judge for matching commands without poisoning on denial", async () => {
  let verdict: JudgeVerdict | null = { safe: false, reasoning: "prints secret value", fromLLM: true };
  const judged: string[] = [];
  const core: IHarnessCore = {
    ...new HarnessCore(),
    shouldInvokeJudge: (command: string) => command.includes(".env"),
    invokeJudge: async (command: string) => {
      judged.push(command);
      return verdict;
    },
  };
  const policy = await createOpenCodeTestRuntime({
    runtime,
    core,
    evaluatePolicies: () => allow,
  });

  const nonMatching = toolEvent("shell", "session", "plain", { command: "echo ok" });
  await policy.before(nonMatching);
  expect(judged).toEqual([]);
  policy.after(nonMatching);

  const blocked = toolEvent("shell", "session", "judge-deny", { command: "cat .env" });
  await expect(policy.before(blocked)).rejects.toThrow("Blocked by safety policy: prints secret value");
  const blockedPerm = permissionEvent("session", "judge-deny", "allow");
  await policy.evaluatePermission(blockedPerm);
  expect(blockedPerm.effect).toBe("ask");

  for (const [id, nextVerdict] of [
    ["judge-allow", { safe: true, reasoning: "metadata only", fromLLM: true }],
    ["judge-null", null],
  ] as const) {
    verdict = nextVerdict;
    const allowedTool = toolEvent("shell", "session", id, { command: "ls .env" });
    await policy.before(allowedTool);
    const perm = permissionEvent("session", id, "ask");
    await policy.evaluatePermission(perm);
    expect(perm.effect).toBe("allow");
    policy.after(allowedTool);
  }
  expect(judged).toEqual(["cat .env", "ls .env", "ls .env"]);
});

test("OpenCode discards a shell preflight when the LLM judge fails", async () => {
  let failJudge = true;
  const core: IHarnessCore = {
    ...new HarnessCore(),
    shouldInvokeJudge: () => true,
    invokeJudge: async () => {
      if (failJudge) {
        throw new Error("judge unavailable");
      }
      return { safe: true, reasoning: "safe", fromLLM: true };
    },
  };
  const policy = await createOpenCodeTestRuntime({ runtime, core, evaluatePolicies: () => allow });
  const failed = toolEvent("shell", "session", "judge-error", { command: "echo first" });

  await expect(policy.before(failed)).rejects.toThrow("judge unavailable");
  const failedPermission = permissionEvent("session", "judge-error", "allow");
  await policy.evaluatePermission(failedPermission);
  expect(failedPermission.effect).toBe("ask");

  failJudge = false;
  const allowed = toolEvent("shell", "session", "judge-recovered", { command: "echo second" });
  await policy.before(allowed);
  const allowedPermission = permissionEvent("session", "judge-recovered", "ask");
  await policy.evaluatePermission(allowedPermission);
  expect(allowedPermission.effect).toBe("allow");
});

test("OpenCode never claims the prompt endpoint and relays nested deferred approvals and denials", async () => {
  const unservedEnv: Record<string, string | undefined> = {};
  const unserved = await createOpenCodeTestRuntime({
    runtime,
    evaluatePolicies: () => defer,
    environment: unservedEnv,
  });
  expect(unservedEnv[SAFETY_CORE_PROMPT_SOCKET]).toBeUndefined();
  expect(unservedEnv[SAFETY_CORE_PROMPT_ROOT_PID]).toBeUndefined();

  const unservedTool = toolEvent("shell", "unserved", "unserved-call", { command: "unserved-command" });
  await unserved.before(unservedTool);
  const unservedPerm = permissionEvent("unserved", "unserved-call");
  await unserved.evaluatePermission(unservedPerm);
  expect(unservedPerm.effect).toBe("ask");

  const prompts: string[] = [];
  let approve = true;
  const server = await createPermissionPromptServer(async (request) => {
    prompts.push(request.message);
    return approve;
  });
  const environment: Record<string, string | undefined> = {
    [SAFETY_CORE_PROMPT_SOCKET]: server.path,
    [SAFETY_CORE_PROMPT_ROOT_PID]: "nested-root",
  };
  try {
    const policy = await createOpenCodeTestRuntime({ runtime, evaluatePolicies: () => defer, environment });

    const approvedTool = toolEvent("shell", "nested", "approved-call", { command: "approved-command" });
    await policy.before(approvedTool);
    const approvedPerm = permissionEvent("nested", "approved-call");
    await policy.evaluatePermission(approvedPerm);
    expect(approvedPerm.effect).toBe("allow");
    policy.after(approvedTool);

    approve = false;
    const rejectedTool = toolEvent("shell", "nested", "rejected-call", { command: "rejected-command" });
    await policy.before(rejectedTool);
    const rejectedPerm = permissionEvent("nested", "rejected-call");
    await policy.evaluatePermission(rejectedPerm);
    expect(rejectedPerm.effect).toBe("deny");

    const nativeDeniedPerm = permissionEvent("nested", "rejected-call", "deny");
    await policy.evaluatePermission(nativeDeniedPerm);
    expect(nativeDeniedPerm.effect).toBe("deny");
    policy.after(rejectedTool);

    expect(prompts).toEqual([expect.stringContaining("approved-command"), expect.stringContaining("rejected-command")]);
  } finally {
    await server.close();
  }
});

test("OpenCode poisons shell execution after evaluation failure and recovers only on valid reload", async () => {
  const initial = { ...runtime, revision: 0 } as LoadedPolicyRuntime & { revision: number };
  const replacement = { ...runtime, revision: 1 } as LoadedPolicyRuntime & { revision: number };
  let reloads = 0;
  let evaluations = 0;

  const policy = await createPolicyRuntime(
    {
      environment: {},
      runtime: initial,
      loadRuntime: async () => {
        reloads++;
        if (reloads === 1 || reloads === 3) {
          throw new Error("invalid replacement");
        }
        return replacement;
      },
      evaluatePolicies: (loaded) => {
        evaluations++;
        if ((loaded as typeof initial).revision === 0) {
          throw new Error("policy failure");
        }
        return allow;
      },
    },
    openCodeContext("/workspace"),
  );

  await expect(policy.before(toolEvent("shell", "session", "first", { command: "first" }))).rejects.toThrow(
    "Safety policy failed: policy failure",
  );
  const poisonedShell = permissionEvent("session", "first", "allow");
  await policy.evaluatePermission(poisonedShell);
  expect(poisonedShell.effect).toBe("deny");

  const nonShellPerm: PermissionEvent = { action: "edit", sessionID: "session", effect: "allow" };
  await policy.evaluatePermission(nonShellPerm);
  expect(nonShellPerm.effect).toBe("allow");

  await expect(policy.before(toolEvent("shell", "other", "second", { command: "second" }))).rejects.toThrow(
    "Safety policy failed: policy failure",
  );
  expect(evaluations).toBe(1);

  await policy.reload();
  const stillPoisoned = permissionEvent("session", "after-failed-reload", "allow");
  await policy.evaluatePermission(stillPoisoned);
  expect(stillPoisoned.effect).toBe("deny");

  await policy.reload();
  const recoveredTool = toolEvent("shell", "session", "recovered", { command: "id" });
  await policy.before(recoveredTool);
  const recoveredPerm = permissionEvent("session", "recovered");
  await policy.evaluatePermission(recoveredPerm);
  expect(recoveredPerm.effect).toBe("allow");
  policy.after(recoveredTool);

  await policy.reload();
  const keptGoodTool = toolEvent("shell", "session", "kept-good", { command: "id" });
  await policy.before(keptGoodTool);
  const keptGoodPerm = permissionEvent("session", "kept-good");
  await policy.evaluatePermission(keptGoodPerm);
  expect(keptGoodPerm.effect).toBe("allow");
  expect(reloads).toBe(3);
  expect(evaluations).toBe(3);
});

test("OpenCode startup fails when configuration is missing", async () => {
  const home = mkdtempSync(join(tmpdir(), "safety-core-opencode-startup-"));
  try {
    await expect(createOpenCodeTestRuntime({ environment: { SAFETY_CORE_CONFIG_HOME: home } })).rejects.toThrow(
      "config.json",
    );
  } finally {
    rmSync(home, { force: true, recursive: true });
  }
});

test("OpenCode passes exact inherited environment values to a real DSL permission policy", async () => {
  const root = mkdtempSync(join(tmpdir(), "safety-core-opencode-environment-"));
  try {
    const expectedCanary = "exact-inherited-value-!$%";
    const home = join(root, "home");
    const policyPath = join(root, "environment.policy.json");
    mkdirSync(join(home, "safety-core"), { recursive: true });
    writeFileSync(policyPath, JSON.stringify(environmentPermissionPolicy(expectedCanary)));
    writeFileSync(
      join(home, "safety-core", "config.json"),
      JSON.stringify({
        version: 1,
        policies: [policyPath],
        projectPolicies: { mode: "disabled" },
        bashAnalysis: limits,
      }),
    );

    const loaded = await loadPolicyRuntime(root, { SAFETY_CORE_CONFIG_HOME: home });
    const environment: Record<string, string | undefined> = { CANARY_INHERITED: expectedCanary };
    const policy = await createOpenCodeTestRuntime({ runtime: loaded, environment }, openCodeContext(root));

    for (const [id, value, expected] of [
      ["matching", expectedCanary, "allow"],
      ["mismatched", "corrupted-canary", "ask"],
      ["unset", undefined, "ask"],
    ] as const) {
      if (value === undefined) {
        delete environment.CANARY_INHERITED;
      } else {
        environment.CANARY_INHERITED = value;
      }
      const event = toolEvent("shell", "session", id, { command: "printf canary" });
      await policy.before(event);
      const permission = permissionEvent("session", id);
      await policy.evaluatePermission(permission);
      policy.after(event);
      expect(permission.effect, id).toBe(expected);
    }
  } finally {
    rmSync(root, { force: true, recursive: true });
  }
});

test("OpenCode loads and evaluates an all-mode project DSL policy from its plugin directory", async () => {
  const root = mkdtempSync(join(tmpdir(), "safety-core-opencode-project-"));
  try {
    const home = join(root, "home");
    const project = join(root, "project");
    mkdirSync(join(home, "safety-core"), { recursive: true });
    mkdirSync(join(project, ".safety-core"), { recursive: true });
    writeFileSync(
      join(home, "safety-core", "config.json"),
      JSON.stringify({
        version: 1,
        policies: [],
        projectPolicies: { mode: "all" },
        bashAnalysis: limits,
      }),
    );
    writeFileSync(
      join(project, ".safety-core", "config.json"),
      JSON.stringify({ version: 1, policies: ["project.policy.json"] }),
    );
    writeFileSync(
      join(project, "project.policy.json"),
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

    const policy = await createOpenCodeTestRuntime(
      { environment: { SAFETY_CORE_CONFIG_HOME: home } },
      openCodeContext(project),
    );
    const allowedEvent = toolEvent("shell", "session", "project-allow", { command: "true" });
    await policy.before(allowedEvent);
    const allowedPermission = permissionEvent("session", "project-allow", "ask");
    await policy.evaluatePermission(allowedPermission);
    expect(allowedPermission.effect).toBe("allow");
    policy.after(allowedEvent);

    const deferredEvent = toolEvent("shell", "session", "project-defer", { command: "printf unapproved" });
    await policy.before(deferredEvent);
    const deferredPermission = permissionEvent("session", "project-defer", "allow");
    await policy.evaluatePermission(deferredPermission);
    expect(deferredPermission.effect).toBe("ask");
    policy.after(deferredEvent);
  } finally {
    rmSync(root, { force: true, recursive: true });
  }
});

function environmentPermissionPolicy(expectedValue: string): Record<string, unknown> {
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
            when: {
              call: "environmentValueEquals",
              args: [{ call: "environmentLookup", args: ["CANARY_INHERITED"] }, expectedValue],
            },
            action: { decision: "allow", reason: ["inherited environment canary"] },
          },
        ],
        default: { decision: "defer" },
        end: { decision: "defer" },
      },
    },
  };
}
