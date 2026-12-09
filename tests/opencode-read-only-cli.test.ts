import { expect, test } from "bun:test";
import type { BashPolicyEvaluation, LoadedPolicyRuntime } from "../packages/core/src/index.ts";
import { createOpenCodeTestRuntime, permissionEvent, toolEvent } from "./opencode-v2-runtime.ts";

const limits = { maxFunctionDepth: 8, maxNestedScriptDepth: 8, maxSteps: 100, maxWorkItems: 100 };
const runtime = {
  config: { bashAnalysis: limits },
  policySet: { policies: [], sources: [] },
  limits,
} as unknown as LoadedPolicyRuntime;
const result = (decision: "allow" | "deny" | "defer"): BashPolicyEvaluation => ({
  decision,
  analysis: { complete: decision !== "defer" },
  events: [],
  traces: [],
});

test("OpenCode V2 keeps one immutable loaded policy set across permission callbacks", async () => {
  let loads = 0;
  const policy = await createOpenCodeTestRuntime({
    loadRuntime: async () => {
      loads++;
      return runtime;
    },
    evaluatePolicies: (_runtime, source) => result(source === "safe" ? "allow" : "defer"),
  });
  const safe = toolEvent("shell", "session", "safe", { command: "safe" });
  await policy.before(safe);
  const allowed = permissionEvent("session", "safe");
  await policy.evaluatePermission(allowed);
  expect(allowed.effect).toBe("allow");
  policy.after(safe);
  const unknown = toolEvent("shell", "session", "unknown", { command: "unknown" });
  await policy.before(unknown);
  const deferred = permissionEvent("session", "unknown");
  await policy.evaluatePermission(deferred);
  expect(loads).toBe(1);
  expect(deferred.effect).toBe("ask");
});
