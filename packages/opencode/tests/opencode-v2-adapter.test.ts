import { afterAll, beforeAll, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  type BashPolicyEvaluation,
  createPermissionPromptServer,
  initBundledBashParser,
  type LoadedPolicyRuntime,
} from "../../core/src/index.ts";
import OpenCodeV2Plugin, {
  createOpenCodeV2PolicyRuntime,
  normalizeOpenCodeV2ToolName,
  registerOpenCodeV2ReloadCommand,
} from "../extension.ts";
import { OPENCODE_POLICY_RELOAD_COMMAND } from "../src/reload.ts";
import { createOpenCodeTestRuntime, openCodeContext, permissionEvent, toolEvent } from "./opencode-v2-runtime.ts";

const configHome = mkdtempSync(join(tmpdir(), "safety-core-opencode-v2-"));
const originalConfigHome = process.env.SAFETY_CORE_CONFIG_HOME;

beforeAll(async () => {
  process.env.SAFETY_CORE_CONFIG_HOME = configHome;
  mkdirSync(join(configHome, "safety-core"), { recursive: true });
  writeFileSync(
    join(configHome, "safety-core", "config.json"),
    JSON.stringify({
      version: 1,
      policies: [],
      projectPolicies: { mode: "disabled" },
      bashAnalysis: { maxFunctionDepth: 8, maxNestedScriptDepth: 8, maxSteps: 100, maxWorkItems: 100 },
    }),
  );
  await initBundledBashParser();
});

afterAll(() => {
  if (originalConfigHome === undefined) {
    delete process.env.SAFETY_CORE_CONFIG_HOME;
  } else {
    process.env.SAFETY_CORE_CONFIG_HOME = originalConfigHome;
  }
  rmSync(configHome, { force: true, recursive: true });
});

test("OpenCode v2 exports a native plugin definition", () => {
  expect(OpenCodeV2Plugin.id).toBe("safety-core");
  expect(OpenCodeV2Plugin.setup).toBeInstanceOf(Function);
});

test("OpenCode v2 setup registers native V2 hooks without a V1 hook map", async () => {
  const hooks = new Map<string, (event: any) => Promise<void>>();
  const toolHooks = new Map<string, (event: any) => Promise<void> | void>();
  let command: { execute: (input: unknown) => Promise<void> } | undefined;
  const cleanup = await OpenCodeV2Plugin.setup({
    location: { directory: process.cwd() },
    agent: { list: async () => [] },
    session: { get: async () => ({}), context: async () => [] },
    command: {
      transform: async (callback) => {
        callback({ add: (definition) => (command = definition) });
        return { dispose: async () => {} };
      },
    },
    tool: {
      hook: async (name, callback) => {
        toolHooks.set(name, callback);
        return { dispose: async () => {} };
      },
    },
    permission: {
      hook: async (name, callback) => {
        hooks.set(`permission.${name}`, callback);
      },
    },
    event: { subscribe: async function* () {} },
  });

  expect([...hooks.keys()]).toEqual(["permission.evaluate"]);
  expect([...toolHooks.keys()]).toEqual(["execute.before", "execute.after"]);
  const before = toolHooks.get("execute.before")!;
  await expect(before({ tool: "read", sessionID: "s", id: "c", input: { path: ".env" } })).rejects.toThrow(
    "Blocked by safety policy",
  );
  for (let seed = 0; seed < 1_024; seed++) {
    await expect(
      before({ tool: "read", sessionID: "s", id: `c-${seed}`, input: { path: `private-${seed}.pem` } }),
      `seed ${seed}`,
    ).rejects.toThrow("Blocked by safety policy");
  }
  await command!.execute({ untrusted: true });
  await cleanup!();
});

test("property: OpenCode v2 maps only the shell tool to the legacy bash policy across 1,024 names", () => {
  for (let seed = 0; seed < 1_024; seed++) {
    const tool = seed % 7 === 0 ? "shell" : `tool-${seed.toString(36)}`;
    expect(normalizeOpenCodeV2ToolName(tool), `seed ${seed}`).toBe(tool === "shell" ? "bash" : tool);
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

test("property: OpenCode v2 reload command ignores all 1,024 invocation payloads", async () => {
  let execute: ((input: unknown) => Promise<void>) | undefined;
  let reloads = 0;
  await registerOpenCodeV2ReloadCommand(
    {
      transform: async (callback) => {
        callback({ add: (command) => (execute = command.execute) });
        return { dispose: async () => {} };
      },
    },
    async () => {
      reloads++;
    },
  );

  for (let seed = 0; seed < 1_024; seed++) {
    await execute!({ seed, text: `untrusted-${seed}` });
    expect(reloads, `seed ${seed}`).toBe(seed + 1);
  }
});

const limits = { maxFunctionDepth: 8, maxNestedScriptDepth: 8, maxSteps: 100, maxWorkItems: 100 };
const runtime = {
  config: { bashAnalysis: limits },
  policySet: { policies: [], sources: [] },
  limits,
} as unknown as LoadedPolicyRuntime;
const allow: BashPolicyEvaluation = { decision: "allow", analysis: { complete: true }, events: [], traces: [] };
const deny: BashPolicyEvaluation = { decision: "deny", analysis: { complete: true }, events: [], traces: [] };
const defer: BashPolicyEvaluation = { decision: "defer", analysis: { complete: false }, events: [], traces: [] };

test("OpenCode V2 maps shell permission outcomes through its policy runtime", async () => {
  const policy = await createOpenCodeTestRuntime({
    runtime,
    evaluatePolicies: (_runtime, source) => (source === "allow" ? allow : source === "deny" ? deny : defer),
  });

  for (const [source, expected] of [
    ["allow", "allow"],
    ["deny", "deny"],
    ["defer", "ask"],
  ] as const) {
    const tool = toolEvent("shell", "session", source, { command: source });
    if (source === "deny") {
      await expect(policy.before(tool)).rejects.toThrow();
      continue;
    }
    await policy.before(tool);
    const permission = permissionEvent("session", source);
    await policy.evaluatePermission(permission);
    expect(permission.effect).toBe(expected);
    policy.after(tool);
  }
});

test("OpenCode never claims the prompt endpoint it cannot serve", async () => {
  const previous = process.env.SAFETY_CORE_PROMPT_SOCKET;
  const previousRootPID = process.env.SAFETY_CORE_PROMPT_ROOT_PID;
  delete process.env.SAFETY_CORE_PROMPT_SOCKET;
  delete process.env.SAFETY_CORE_PROMPT_ROOT_PID;
  try {
    const policy = await createOpenCodeTestRuntime({ runtime, evaluatePolicies: () => defer });
    expect(process.env.SAFETY_CORE_PROMPT_SOCKET).toBeUndefined();
    expect(process.env.SAFETY_CORE_PROMPT_ROOT_PID).toBeUndefined();

    // With no dialogs and no inherited endpoint the native ask stays intact.
    const tool = toolEvent("shell", "unserved", "unserved-call", { command: "unserved-command" });
    await policy.before(tool);
    const permission = permissionEvent("unserved", "unserved-call");
    await policy.evaluatePermission(permission);
    expect(permission.effect).toBe("ask");
  } finally {
    if (previous === undefined) {
      delete process.env.SAFETY_CORE_PROMPT_SOCKET;
    } else {
      process.env.SAFETY_CORE_PROMPT_SOCKET = previous;
    }
    if (previousRootPID === undefined) {
      delete process.env.SAFETY_CORE_PROMPT_ROOT_PID;
    } else {
      process.env.SAFETY_CORE_PROMPT_ROOT_PID = previousRootPID;
    }
  }
});

test("OpenCode forwards nested deferred Bash permission to the root prompt socket", async () => {
  const previous = process.env.SAFETY_CORE_PROMPT_SOCKET;
  const previousRootPID = process.env.SAFETY_CORE_PROMPT_ROOT_PID;
  const prompts: string[] = [];
  const server = await createPermissionPromptServer(async (request) => {
    prompts.push(request.message);
    return true;
  });
  process.env.SAFETY_CORE_PROMPT_SOCKET = server.path;
  process.env.SAFETY_CORE_PROMPT_ROOT_PID = "nested-root";
  try {
    const policy = await createOpenCodeTestRuntime({ runtime, evaluatePolicies: () => defer });
    const tool = toolEvent("shell", "nested", "nested-call", { command: "nested-command" });
    await policy.before(tool);
    const permission = permissionEvent("nested", "nested-call");
    await policy.evaluatePermission(permission);
    expect(permission.effect).toBe("allow");
    expect(prompts).toEqual([expect.stringContaining("nested-command")]);
  } finally {
    if (previous === undefined) {
      delete process.env.SAFETY_CORE_PROMPT_SOCKET;
    } else {
      process.env.SAFETY_CORE_PROMPT_SOCKET = previous;
    }
    if (previousRootPID === undefined) {
      delete process.env.SAFETY_CORE_PROMPT_ROOT_PID;
    } else {
      process.env.SAFETY_CORE_PROMPT_ROOT_PID = previousRootPID;
    }
    await server.close();
  }
});

test("property: OpenCode V2 maps 1,024 independent permission outcomes", async () => {
  const evaluatePolicies = (_runtime: LoadedPolicyRuntime, source: string) =>
    source === "allow" ? allow : source === "deny" ? deny : defer;
  const policy = await createOpenCodeTestRuntime({ runtime, evaluatePolicies });

  for (let seed = 0; seed < 1_024; seed++) {
    const source = (["allow", "deny", "defer"] as const)[seed % 3]!;
    const tool = toolEvent("shell", "session", String(seed), { command: source });
    if (source === "deny") {
      await expect(policy.before(tool)).rejects.toThrow();
      continue;
    }
    await policy.before(tool);
    const permission = permissionEvent("session", String(seed));
    await policy.evaluatePermission(permission);
    policy.after(tool);
    expect(permission.effect, `seed ${seed}`).toBe(source === "defer" ? "ask" : source);
  }
});

test("OpenCode reload action replaces the active runtime and keeps it on reload failure", async () => {
  const initial = { ...runtime, revision: 0 } as LoadedPolicyRuntime & { revision: number };
  const replacement = { ...runtime, revision: 1 } as LoadedPolicyRuntime & { revision: number };
  let reloads = 0;
  const policy = await createOpenCodeV2PolicyRuntime(
    {
      runtime: initial,
      loadRuntime: async () => {
        reloads++;
        if (reloads === 2) {
          throw new Error("invalid replacement");
        }
        return replacement;
      },
      evaluatePolicies: (loaded) => ((loaded as typeof replacement).revision === 1 ? allow : deny),
    },
    openCodeContext(),
  );
  await expect(policy.before(toolEvent("shell", "session", "before", { command: "id" }))).rejects.toThrow();
  await policy.reload();
  const after = toolEvent("shell", "session", "after", { command: "id" });
  await policy.before(after);
  const allowed = permissionEvent("session", "after");
  await policy.evaluatePermission(allowed);
  expect(allowed.effect).toBe("allow");

  await policy.reload();
  const afterFailure = toolEvent("shell", "session", "after-failure", { command: "id" });
  await policy.before(afterFailure);
  const stillAllowed = permissionEvent("session", "after-failure");
  await policy.evaluatePermission(stillAllowed);
  expect(stillAllowed.effect).toBe("allow");
  expect(reloads).toBe(2);
});
