import { beforeAll, expect, test } from "bun:test";
import type { BashPolicyEvaluation, LoadedPolicyRuntime } from "@safety-core/core";
import { createBashTestHarness } from "../../core/tests/bash-analysis-helpers.ts";
import {
  checkBashFilePermissions,
  combineBashPermissionVerdicts,
  type HarnessFilePermission,
} from "../../core/src/policy/file-permissions.ts";
import type { ValidatedBashPolicy } from "../../core/src/policy/types.ts";
import { createOpenCodeBashPreflights, openCodeBashPermissionStatus } from "../src/preflight.ts";
import { createOpenCodeTestRuntime, openCodeContext, permissionEvent, toolEvent } from "./opencode-v2-runtime.ts";

const bashTest = createBashTestHarness();
const { analyzeBashWithPolicies } = bashTest;

beforeAll(() => bashTest.initialize(import.meta.url));
const limits = { maxFunctionDepth: 8, maxNestedScriptDepth: 8, maxSteps: 100, maxWorkItems: 100 };
const commandPolicy: ValidatedBashPolicy = {
  source: { canonicalPath: "/fixture.policy.json" },
  layer: "permission",
  select: [],
  evaluate: () => ({ kind: "allow", reason: [] }),
};
const runtime = {
  config: { bashAnalysis: limits },
  policySet: { policies: [commandPolicy], sources: [] },
  limits,
} as unknown as LoadedPolicyRuntime;
const evaluation = (decision: "allow" | "defer" | "deny"): BashPolicyEvaluation => ({
  decision,
  events: [],
  traces: [],
  analysis: { complete: true },
});
const identity = { sessionID: "session", callID: "call" };

test("preflight ledger retains every outstanding generation and retires each exactly", () => {
  const calls = createOpenCodeBashPreflights();
  const firstArgs = {};
  const replacementArgs = {};
  const first = calls.begin(identity, "foo >first", "/first", firstArgs);
  expect(calls.get(identity)).toMatchObject({ kind: "indeterminate", reason: "pending" });
  calls.complete(first, evaluation("allow"));
  expect(calls.get(identity)).toMatchObject({ source: "foo >first", cwd: "/first", evaluation: { decision: "allow" } });
  const replacement = calls.begin(identity, "foo >second", "/second", replacementArgs);
  expect(calls.get(identity)).toMatchObject({ kind: "indeterminate", reason: "overlapping-reuse" });
  calls.complete(first, evaluation("allow"));
  expect(calls.get(identity)).toMatchObject({ kind: "indeterminate", reason: "overlapping-reuse" });
  calls.complete(replacement, evaluation("defer"));
  expect(openCodeBashPermissionStatus(calls.get(identity), "allow")).toBe("ask");
  calls.discard(first);
  expect(calls.get(identity)).toBeDefined();
  calls.finish(identity, firstArgs);
  expect(calls.get(identity)).toBeDefined();
  calls.finish(identity, replacementArgs);
  expect(calls.get(identity)).toBeUndefined();
});

test("clear/discard cannot resurrect stale async results and incomplete identities never cache", () => {
  const calls = createOpenCodeBashPreflights();
  for (const context of [{}, { sessionID: "session" }, { callID: "call" }, { sessionID: "", callID: "call" }]) {
    expect(calls.begin(context, "foo", "/workspace")).toBeUndefined();
    expect(calls.get(context)).toBeUndefined();
  }
  const old = calls.begin(identity, "foo", "/workspace");
  calls.clear();
  calls.complete(old, evaluation("allow"));
  expect(calls.get(identity)).toMatchObject({ kind: "indeterminate", reason: "invalidated" });
  const pending = calls.begin(identity, "foo", "/workspace");
  calls.discard(pending);
  calls.complete(pending, evaluation("allow"));
  expect(calls.get(identity)).toMatchObject({ kind: "indeterminate", reason: "invalidated" });
});

test("permission mapping preserves native deny and maps the aggregate command/file defer to ask", () => {
  for (const native of ["allow", "ask", "deny"] as const) {
    expect(openCodeBashPermissionStatus(undefined, native)).toBe(native);
    for (const verdict of ["allow", "defer", "deny"] as const) {
      expect(
        openCodeBashPermissionStatus(
          { kind: "complete", source: "foo", cwd: "/workspace", evaluation: evaluation(verdict) },
          native,
        ),
      ).toBe(native === "deny" ? "deny" : verdict === "defer" ? "ask" : verdict);
    }
  }
});

test("property: every command/file verdict combination is reduced restrictively and independent of file order", async () => {
  const verdicts = ["allow", "defer", "deny"] as const;
  for (const command of verdicts) {
    for (const a of verdicts) {
      for (const b of verdicts) {
        for (const c of verdicts) {
          const all = [command, a, b, c];
          const expected = all.some((verdict) => verdict === "deny")
            ? "deny"
            : all.some((verdict) => verdict === "defer")
              ? "defer"
              : "allow";
          const result = analyzeBashWithPolicies({
            source: "foo >first >second >third",
            cwd: "/workspace",
            initialEnvironment: { kind: "verified", values: {} },
            policies: [
              {
                ...commandPolicy,
                evaluate: () => (command === "defer" ? { kind: "defer" } : { kind: command, reason: [] }),
              },
            ],
          });
          for (const files of [
            [a, b, c],
            [c, a, b],
            [b, c, a],
          ]) {
            let checked = 0;
            const combined = await checkBashFilePermissions(result, { check: () => files[checked++]! });
            expect(combined.decision).toBe(expected);
            if (command !== "deny") {
              expect(combined.filePermissionChecks!.map((check) => check.decision)).toEqual(files);
            }
            expect(combineBashPermissionVerdicts([command, ...files])).toBe(expected);
          }
        }
      }
    }
  }
});

test("OpenCode V2 uses stored file verdicts instead of rechecking or approving reduced patterns", async () => {
  let filePermission: HarnessFilePermission = "ask";
  let evaluated = 0;
  let checked = 0;
  const policy = await createOpenCodeTestRuntime(
    {
      runtime,
      evaluatePolicies: (loaded, source, context) => {
        evaluated++;
        return analyzeBashWithPolicies({
          source,
          ...(context?.cwd === undefined ? {} : { cwd: context.cwd }),
          policies: loaded.policySet.policies,
          initialEnvironment: { kind: "verified", values: {} },
        });
      },
      filePermissions: () => ({
        check: () => {
          checked++;
          return filePermission;
        },
      }),
    },
    openCodeContext("/workspace"),
  );
  for (const initial of ["allow", "ask", "deny"] as const) {
    const permission = permissionEvent(identity.sessionID, identity.callID, initial);
    await policy.evaluatePermission(permission);
    expect(permission.effect).toBe(initial);
  }
  expect(evaluated).toBe(0);
  const tool = toolEvent("shell", identity.sessionID, identity.callID, { command: "foo >out", workdir: "/external" });
  await policy.before(tool);
  expect(evaluated).toBe(1);
  expect(checked).toBe(1);
  filePermission = "allow";
  for (const initial of ["allow", "ask", "deny"] as const) {
    const permission = permissionEvent(identity.sessionID, identity.callID, initial);
    await policy.evaluatePermission(permission);
    expect(permission.effect).toBe(initial === "deny" ? "deny" : "ask");
  }
  expect(evaluated).toBe(1);
  expect(checked).toBe(1);
  policy.after(tool);
});

test("OpenCode V2 retires preflight records on tool completion and every reload attempt", async () => {
  let reloads = 0;
  const policy = await createOpenCodeTestRuntime({
    runtime,
    evaluatePolicies: (_loaded, source) => evaluation(source === "deny" ? "deny" : "allow"),
    filePermissions: () => ({ check: () => "allow" }),
    loadRuntime: async () => {
      if (++reloads === 2) {
        throw new Error("replacement failed");
      }
      return runtime;
    },
  });
  const tool = (id: string, command = "foo >out") => toolEvent("shell", "session", id, { command });
  const permission = (id: string) => permissionEvent("session", id);

  expect((await permission("missing")).effect).toBe("ask");
  const completed = tool("completed");
  await policy.before(completed);
  const allowed = permission("completed");
  await policy.evaluatePermission(allowed);
  expect(allowed.effect).toBe("allow");
  policy.after(completed);
  expect((await permission("completed")).effect).toBe("ask");

  for (let attempt = 0; attempt < 2; attempt++) {
    const pending = tool(`reload-${attempt}`);
    await policy.before(pending);
    await policy.reload();
    const afterReload = permission(`reload-${attempt}`);
    await policy.evaluatePermission(afterReload);
    expect(afterReload.effect).toBe("ask");
  }
  await expect(policy.before(tool("denied", "deny"))).rejects.toThrow();
  expect((await permission("denied")).effect).toBe("ask");
});

test("property: independent calls cannot share preflight records and old retries cannot overwrite new ones", () => {
  const calls = createOpenCodeBashPreflights();
  for (let seed = 0; seed < 128; seed++) {
    const context = { sessionID: `session-${seed % 7}`, callID: `call-${seed}` };
    const oldArgs = {};
    const currentArgs = {};
    const old = calls.begin(context, "old >out", "/old", oldArgs);
    const current = calls.begin(context, "new >out", "/new", currentArgs);
    calls.complete(current, evaluation("defer"));
    calls.complete(old, evaluation("allow"));
    expect(calls.get(context)).toMatchObject({ kind: "indeterminate", reason: "overlapping-reuse" });
    expect(calls.get({ ...context, sessionID: "another" })).toBeUndefined();
    calls.finish(context, currentArgs);
    expect(openCodeBashPermissionStatus(calls.get(context), "allow")).toBe("ask");
    calls.finish(context, oldArgs);
    expect(calls.get(context)).toBeUndefined();
  }
});

test("OpenCode V2 retains an older pending file ask after a newer generation retires", async () => {
  let checks = 0;
  let resolveOlder!: (permission: HarnessFilePermission) => void;
  let started!: () => void;
  const startedOlder = new Promise<void>((resolve) => {
    started = resolve;
  });
  const policy = await createOpenCodeTestRuntime(
    {
      runtime,
      evaluatePolicies: (loaded, source, context) =>
        analyzeBashWithPolicies({
          source,
          ...(context?.cwd === undefined ? {} : { cwd: context.cwd }),
          policies: loaded.policySet.policies,
          initialEnvironment: { kind: "verified", values: {} },
        }),
      filePermissions: () => ({
        check: () => {
          if (++checks !== 1) {
            return "allow";
          }
          started();
          return new Promise<HarnessFilePermission>((resolve) => {
            resolveOlder = resolve;
          });
        },
      }),
    },
    openCodeContext("/workspace"),
  );
  const olderArgs = { command: "foo >older" };
  const newerArgs = { command: "foo >newer" };
  const olderTool = toolEvent("shell", identity.sessionID, identity.callID, olderArgs);
  const older = policy.before(olderTool);
  await startedOlder;
  const newerTool = toolEvent("shell", identity.sessionID, identity.callID, newerArgs);
  await policy.before(newerTool);
  const whileOverlap = permissionEvent(identity.sessionID, identity.callID, "allow");
  await policy.evaluatePermission(whileOverlap);
  expect(whileOverlap.effect).toBe("ask");
  policy.after(newerTool);
  const stillPending = permissionEvent(identity.sessionID, identity.callID, "allow");
  await policy.evaluatePermission(stillPending);
  expect(stillPending.effect).toBe("ask");
  resolveOlder("ask");
  await older;
  const afterNewRetired = permissionEvent(identity.sessionID, identity.callID, "allow");
  await policy.evaluatePermission(afterNewRetired);
  expect(afterNewRetired.effect).toBe("ask");
  expect(checks).toBe(2);
  policy.after(olderTool);
});

test("outstanding older denials are retained and late retired tokens cannot modify survivors", () => {
  const calls = createOpenCodeBashPreflights();
  const olderArgs = {};
  const newerArgs = {};
  const older = calls.begin(identity, "foo >older", "/old", olderArgs);
  const newer = calls.begin(identity, "foo >newer", "/new", newerArgs);
  calls.complete(newer, evaluation("allow"));
  calls.finish(identity, newerArgs);
  calls.complete(older, evaluation("deny"));
  expect(openCodeBashPermissionStatus(calls.get(identity), "allow")).toBe("deny");
  calls.complete(newer, evaluation("allow"));
  calls.discard(newer);
  calls.finish(identity, newerArgs);
  expect(openCodeBashPermissionStatus(calls.get(identity), "allow")).toBe("deny");
  calls.clear();
  expect(openCodeBashPermissionStatus(calls.get(identity), "allow")).toBe("deny");
  calls.finish(identity, olderArgs);
  expect(calls.get(identity)).toBeUndefined();
});

test("property: all completion and retirement permutations retain overlap until the last generation retires", () => {
  const permutations = <T>(values: readonly T[]): T[][] =>
    values.length === 0
      ? [[]]
      : values.flatMap((value, index) =>
          permutations(values.filter((_item, itemIndex) => itemIndex !== index)).map((suffix) => [value, ...suffix]),
        );
  for (const completionOrder of permutations([0, 1, 2])) {
    for (const retirementOrder of permutations([0, 1, 2])) {
      for (const disturbance of ["none", "reload", "uncorrelated"] as const) {
        const calls = createOpenCodeBashPreflights();
        const args = [{}, {}, {}];
        const tokens = args.map((arg, index) => calls.begin(identity, `foo >file-${index}`, `/cwd-${index}`, arg));
        const outstanding = new Set([0, 1, 2]);
        for (let step = 0; step < 3; step++) {
          if (disturbance === "reload") {
            calls.clear();
          }
          if (disturbance === "uncorrelated") {
            calls.finish(identity, {});
          }
          calls.complete(tokens[completionOrder[step]!], evaluation(step === 0 ? "defer" : "allow"));
          expect(openCodeBashPermissionStatus(calls.get(identity), "allow")).toBe("ask");
          const retired = retirementOrder[step]!;
          calls.finish(identity, args[retired]);
          outstanding.delete(retired);
          for (const stale of retirementOrder.slice(0, step + 1)) {
            calls.complete(tokens[stale], evaluation("allow"));
            calls.discard(tokens[stale]);
            calls.finish(identity, args[stale]);
          }
          if (outstanding.size > 0) {
            expect(openCodeBashPermissionStatus(calls.get(identity), "allow")).toBe("ask");
          } else {
            expect(calls.get(identity)).toBeUndefined();
          }
        }
      }
    }
  }
});

test("an uncorrelated terminal cannot retire any outstanding generation", () => {
  const calls = createOpenCodeBashPreflights();
  const args = [{}, {}];
  const tokens = args.map((arg) => calls.begin(identity, "foo", "/workspace", arg));
  calls.finish(identity, {});
  calls.finish(identity, args[1]);
  calls.complete(tokens[0], evaluation("allow"));
  expect(calls.get(identity)).toMatchObject({ kind: "indeterminate", reason: "ambiguous-terminal" });
  expect(openCodeBashPermissionStatus(calls.get(identity), "allow")).toBe("ask");
  calls.finish(identity, args[0]);
  expect(calls.get(identity)).toBeUndefined();
});

test("unknown terminal identity retains a restrictive marker and cannot be undone by late completion", () => {
  const calls = createOpenCodeBashPreflights();
  const args = {};
  const token = calls.begin(identity, "sensitive-source >out", "/workspace", args);
  calls.finish(identity, { ...args });
  calls.complete(token, evaluation("allow"));
  const observation = calls.get(identity);
  expect(observation).toEqual({ kind: "indeterminate", decision: "defer", reason: "ambiguous-terminal" });
  expect(observation).not.toHaveProperty("source");
  expect(observation).not.toHaveProperty("evaluation");
  expect(openCodeBashPermissionStatus(observation, "allow")).toBe("ask");
  calls.complete(token, evaluation("deny"));
  expect(openCodeBashPermissionStatus(calls.get(identity), "allow")).toBe("deny");
  calls.finish(identity, args);
  expect(calls.get(identity)).toBeUndefined();
});

test("reusing an arguments object cannot turn a stale completion into the newest generation", () => {
  const calls = createOpenCodeBashPreflights();
  const args = {};
  const first = calls.begin(identity, "foo >old", "/old", args);
  calls.complete(first, evaluation("allow"));
  calls.finish(identity, args);
  const retry = calls.begin(identity, "foo >new", "/new", args);
  calls.complete(retry, evaluation("allow"));
  expect(openCodeBashPermissionStatus(calls.get(identity), "allow")).toBe("ask");
  calls.finish(identity, args);
  expect(openCodeBashPermissionStatus(calls.get(identity), "allow")).toBe("ask");
});

test("an arguments object shared across distinct calls still identifies each execution separately", () => {
  const calls = createOpenCodeBashPreflights();
  const args = {};
  const other = { sessionID: "session", callID: "other" };
  const first = calls.begin(identity, "foo", "/workspace", args);
  const second = calls.begin(other, "foo", "/workspace", args);
  calls.complete(first, evaluation("allow"));
  calls.complete(second, evaluation("allow"));
  expect(openCodeBashPermissionStatus(calls.get(identity), "ask")).toBe("allow");
  expect(openCodeBashPermissionStatus(calls.get(other), "ask")).toBe("allow");
  calls.finish(identity, args);
  expect(calls.get(identity)).toBeUndefined();
  expect(calls.get(other)).toMatchObject({ kind: "complete" });
  calls.finish(other, args);
  expect(calls.get(other)).toBeUndefined();
  const retry = calls.begin(identity, "foo", "/workspace", args);
  calls.complete(retry, evaluation("allow"));
  expect(openCodeBashPermissionStatus(calls.get(identity), "allow")).toBe("ask");
});

test("overlapping permission generations cannot authorize an old request using a newer allow", () => {
  const calls = createOpenCodeBashPreflights();
  const firstArgs = {};
  const retryArgs = {};
  const first = calls.begin(identity, "foo >protected", "/workspace", firstArgs);
  calls.complete(first, evaluation("defer"));
  const retry = calls.begin(identity, "foo >allowed", "/workspace", retryArgs);
  calls.complete(retry, evaluation("allow"));
  expect(openCodeBashPermissionStatus(calls.get(identity), "allow")).toBe("ask");
  calls.finish(identity, firstArgs);
  expect(openCodeBashPermissionStatus(calls.get(identity), "allow")).toBe("ask");
  calls.finish(identity, retryArgs);
  expect(calls.get(identity)).toBeUndefined();
});

test("OpenCode V2 stale tool completion cannot drop a pending retry's file ask", async () => {
  for (const terminal of ["known", "missing"] as const) {
    for (const retired of [false, true]) {
      for (const permission of ["allow", "ask"] as const) {
        let checks = 0;
        let resolveCheck!: (permission: HarnessFilePermission) => void;
        let started!: () => void;
        const checkStarted = new Promise<void>((resolve) => {
          started = resolve;
        });
        const policy = await createOpenCodeTestRuntime(
          {
            runtime,
            evaluatePolicies: (loaded, source, context) =>
              analyzeBashWithPolicies({
                source,
                ...(context?.cwd === undefined ? {} : { cwd: context.cwd }),
                policies: loaded.policySet.policies,
                initialEnvironment: { kind: "verified", values: {} },
              }),
            filePermissions: () => ({
              check: () => {
                if (++checks === 1) {
                  return "allow";
                }
                started();
                return new Promise<HarnessFilePermission>((resolve) => {
                  resolveCheck = resolve;
                });
              },
            }),
          },
          openCodeContext("/workspace"),
        );
        const firstArgs = { command: "foo >first" };
        const retryArgs = { command: "foo >second" };
        const first = toolEvent("shell", identity.sessionID, identity.callID, firstArgs);
        const retryEvent = toolEvent("shell", identity.sessionID, identity.callID, retryArgs);
        await policy.before(first);
        if (retired) {
          policy.after(first);
        }
        const retry = policy.before(retryEvent);
        await checkStarted;
        policy.after(toolEvent("shell", identity.sessionID, identity.callID, terminal === "known" ? firstArgs : {}));
        const pending = permissionEvent(identity.sessionID, identity.callID, "allow");
        await policy.evaluatePermission(pending);
        expect(pending.effect).toBe("ask");
        resolveCheck(permission);
        await retry;
        const output = permissionEvent(identity.sessionID, identity.callID, "allow");
        await policy.evaluatePermission(output);
        const expected = retired && terminal === "known" && permission === "allow" ? "allow" : "ask";
        expect(output.effect, `${terminal}, retired=${retired}, permission=${permission}`).toBe(expected);
        expect(checks).toBe(2);
        policy.after(retryEvent);
      }
    }
  }
});

test("property: stale completions cannot retire new records across serial reuse and reload", () => {
  for (let seed = 0; seed < 128; seed++) {
    const calls = createOpenCodeBashPreflights();
    const context = { sessionID: `session-${seed % 7}`, callID: `call-${seed}` };
    const oldArgs = {};
    const args = {};
    const old = calls.begin(context, "old >out", "/old", oldArgs);
    calls.complete(old, evaluation("allow"));
    if (seed % 2 === 0) {
      calls.finish(context, oldArgs);
    } else {
      calls.clear();
    }
    const current = calls.begin(context, "new >out", "/new", args);
    if (seed % 3 === 0) {
      calls.complete(current, evaluation("defer"));
    }
    calls.finish(context, oldArgs);
    calls.complete(old, evaluation("allow"));
    calls.discard(old);
    calls.complete(current, evaluation("defer"));
    expect(openCodeBashPermissionStatus(calls.get(context), "allow")).toBe("ask");
    calls.finish(context, args);
    expect(calls.get(context)).toBeUndefined();
  }
});

test("session deletion removes lifecycle markers only for that session", () => {
  const calls = createOpenCodeBashPreflights();
  for (const sessionID of ["first", "second"]) {
    calls.begin({ sessionID, callID: "call" }, "foo", "/workspace");
  }
  calls.clear();
  calls.clearSession("first");
  expect(calls.get({ sessionID: "first", callID: "call" })).toBeUndefined();
  expect(calls.get({ sessionID: "second", callID: "call" })).toMatchObject({ kind: "indeterminate" });
});
