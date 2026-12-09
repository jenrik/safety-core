import { expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type BashPolicyEvaluation, type LoadedPolicyRuntime, loadPolicyRuntime } from "../packages/core/src/index.ts";
import { blockReason } from "../packages/opencode/extension.ts";
import { createOpenCodeTestRuntime, openCodeContext, permissionEvent, toolEvent } from "./opencode-v2-runtime.ts";

const limits = { maxFunctionDepth: 8, maxNestedScriptDepth: 8, maxSteps: 100, maxWorkItems: 100 };
const runtime = {
  config: { bashAnalysis: limits },
  policySet: { policies: [], sources: [] },
  limits,
} as unknown as LoadedPolicyRuntime;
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
const allow: BashPolicyEvaluation = { decision: "allow", analysis: { complete: true }, events: [], traces: [] };
const defer: BashPolicyEvaluation = { decision: "defer", analysis: { complete: false }, events: [], traces: [] };

test("OpenCode V2 uses cached command verdicts and rejects denials during preflight", async () => {
  const policy = await createOpenCodeTestRuntime({
    runtime,
    evaluatePolicies: (_runtime, source) => (source === "deny" ? deny : source === "allow" ? allow : defer),
  });
  const allowEvent = toolEvent("shell", "session", "call", { command: "allow" });
  await policy.before(allowEvent);
  const allowed = permissionEvent("session", "call");
  await policy.evaluatePermission(allowed);
  expect(allowed.effect).toBe("allow");
  await expect(policy.before(toolEvent("shell", "session", "call", { command: "deny" }))).rejects.toThrow(
    "generic denial",
  );
  await policy.before(toolEvent("shell", "session", "call", { command: "defer" }));
  const deferred = permissionEvent("session", "call");
  await policy.evaluatePermission(deferred);
  expect(deferred.effect).toBe("ask");
  expect(blockReason(deny)).toBe("Blocked by safety policy: generic denial");
});

test("OpenCode V2 supplies plugin cwd and an explicit executable resolver", async () => {
  let context: { readonly cwd?: string; readonly executableFilesystem?: unknown } | undefined;
  const policy = await createOpenCodeTestRuntime(
    {
      runtime,
      evaluatePolicies: (_runtime, _source, value) => {
        context = value;
        return defer;
      },
    },
    openCodeContext("/workspace"),
  );
  await policy.before(toolEvent("shell", "session", "call", { command: "id" }));
  expect(context).toMatchObject({ cwd: "/workspace", executableFilesystem: expect.any(Object) });
});

test("OpenCode V2 rejects runtime evaluation failures rather than falling back", async () => {
  const policy = await createOpenCodeTestRuntime({
    runtime,
    evaluatePolicies: () => {
      throw new Error("policy failure");
    },
  });
  await expect(policy.before(toolEvent("shell", "session", "call", { command: "anything" }))).rejects.toThrow(
    "policy failure",
  );
});

test("OpenCode V2 denies permission events after a runtime evaluation failure", async () => {
  let calls = 0;
  const policy = await createOpenCodeTestRuntime(
    {
      runtime,
      evaluatePolicies: () => {
        calls++;
        throw new Error("policy failure");
      },
    },
    openCodeContext("/workspace"),
  );
  await expect(policy.before(toolEvent("shell", "session", "call", { command: "first" }))).rejects.toThrow(
    "policy failure",
  );
  const poisoned = permissionEvent("session", "call");
  await policy.evaluatePermission(poisoned);
  expect(poisoned.effect).toBe("deny");
  await expect(policy.before(toolEvent("shell", "later-session", "second", { command: "second" }))).rejects.toThrow(
    "Safety policy failed: policy failure",
  );
  expect(calls).toBe(1);
});

test("OpenCode V2 source-load failure aborts startup", async () => {
  const previous = process.env.SAFETY_CORE_CONFIG_HOME;
  const home = mkdtempSync(join(tmpdir(), "safety-core-opencode-startup-"));
  try {
    process.env.SAFETY_CORE_CONFIG_HOME = home;
    await expect(createOpenCodeTestRuntime()).rejects.toThrow("config.json");
  } finally {
    if (previous === undefined) {
      delete process.env.SAFETY_CORE_CONFIG_HOME;
    } else {
      process.env.SAFETY_CORE_CONFIG_HOME = previous;
    }
  }
});

test("property: OpenCode V2 supplies every exact inherited canary to a real DSL permission policy", async () => {
  const root = mkdtempSync(join(tmpdir(), "safety-core-opencode-environment-"));
  const home = join(root, "home");
  const policy = join(root, "environment.policy.json");
  mkdirSync(join(home, "safety-core"), { recursive: true });
  writeFileSync(policy, JSON.stringify(environmentPermissionPolicy()));
  writeFileSync(
    join(home, "safety-core", "config.json"),
    JSON.stringify({ version: 1, policies: [policy], projectPolicies: { mode: "disabled" }, bashAnalysis: limits }),
  );
  const loaded = await loadPolicyRuntime(root, { SAFETY_CORE_CONFIG_HOME: home });
  const previous = process.env.CANARY_INHERITED;
  try {
    const policy = await createOpenCodeTestRuntime({ runtime: loaded }, openCodeContext(root));
    for (let index = 0; index < 64; index++) {
      process.env.CANARY_INHERITED = `exact-inherited-${index}-!$%`;
      const event = toolEvent("shell", "session", String(index), { command: "printf canary" });
      await policy.before(event);
      const permission = permissionEvent("session", String(index));
      await policy.evaluatePermission(permission);
      policy.after(event);
      expect(permission.effect, `seed ${index}`).toBe("allow");
    }
    delete process.env.CANARY_INHERITED;
    const event = toolEvent("shell", "session", "unset", { command: "printf canary" });
    await policy.before(event);
    const permission = permissionEvent("session", "unset");
    await policy.evaluatePermission(permission);
    expect(permission.effect).toBe("ask");
  } finally {
    if (previous === undefined) {
      delete process.env.CANARY_INHERITED;
    } else {
      process.env.CANARY_INHERITED = previous;
    }
  }
});

test("OpenCode V2 startup loads an all-mode project DSL policy from its plugin directory", async () => {
  const previous = process.env.SAFETY_CORE_CONFIG_HOME;
  const root = mkdtempSync(join(tmpdir(), "safety-core-opencode-project-"));
  const home = join(root, "home");
  const project = join(root, "project");
  try {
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
    process.env.SAFETY_CORE_CONFIG_HOME = home;
    await expect(createOpenCodeTestRuntime({}, openCodeContext(project))).resolves.toBeDefined();
  } finally {
    if (previous === undefined) {
      delete process.env.SAFETY_CORE_CONFIG_HOME;
    } else {
      process.env.SAFETY_CORE_CONFIG_HOME = previous;
    }
  }
});

test("property: OpenCode V2 outcomes map deterministically across 1,024 permission requests", async () => {
  const policy = await createOpenCodeTestRuntime({
    runtime,
    evaluatePolicies: (_runtime, source) => (source === "allow" ? allow : source === "deny" ? deny : defer),
  });
  for (let seed = 0; seed < 1_024; seed++) {
    const source = (["allow", "deny", "defer"] as const)[seed % 3]!;
    if (source === "deny") {
      await expect(policy.before(toolEvent("shell", "session", String(seed), { command: source }))).rejects.toThrow(
        "generic denial",
      );
      continue;
    }
    const event = toolEvent("shell", "session", String(seed), { command: source });
    await policy.before(event);
    const permission = permissionEvent("session", String(seed));
    await policy.evaluatePermission(permission);
    policy.after(event);
    expect(permission.effect, `seed ${seed}`).toBe(source === "defer" ? "ask" : source);
  }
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
