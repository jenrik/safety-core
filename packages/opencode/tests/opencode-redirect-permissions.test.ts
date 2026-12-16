import { before as beforeAll, test } from "node:test";
import { expect } from "../../core/tests/helpers/test-expect.ts";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { LoadedPolicyRuntime } from "@safety-core/core";
import type { HarnessFileAccessRequest } from "../../core/src/policy/file-permissions.ts";
import type { ExecutableFilesystem } from "../../core/src/policy/filesystem.ts";
import type { ValidatedBashPolicy } from "../../core/src/policy/types.ts";
import { createBashTestHarness } from "../../core/tests/bash-analysis-helpers.ts";
import {
  createOpenCodeFilePermissions,
  evaluateOpenCodePermission,
  type OpenCodePermissionRule,
  type PermissionClient,
} from "../src/file-permissions.ts";
import { createOpenCodeTestRuntime, openCodeContext, permissionEvent, toolEvent } from "./opencode-v2-runtime.ts";

const bashTest = createBashTestHarness();
const { analyzeBashWithPolicies } = bashTest;

beforeAll(() => bashTest.initialize(import.meta.url));
const limits = { maxFunctionDepth: 8, maxNestedScriptDepth: 8, maxSteps: 100, maxWorkItems: 100 };
const commandPolicy: ValidatedBashPolicy = {
  source: { canonicalPath: "/command.policy.json" },
  layer: "permission",
  select: [],
  evaluate: () => ({ kind: "allow", reason: [{ kind: "literal", value: "command allowed" }] }),
};
const runtime = {
  config: { bashAnalysis: limits },
  policySet: { policies: [commandPolicy], sources: [] },
  limits,
} as unknown as LoadedPolicyRuntime;
const evaluatePolicies = (loaded: LoadedPolicyRuntime, source: string, context?: { cwd?: string }) =>
  analyzeBashWithPolicies({
    policies: loaded.policySet.policies,
    source,
    limits,
    ...(context?.cwd === undefined ? {} : { cwd: context.cwd }),
    initialEnvironment: { kind: "verified", values: {} },
  });

const filesystem: ExecutableFilesystem = {
  lstat(path) {
    return ["/workspace", "/workspace/sub", "/external"].includes(path)
      ? { kind: "entry", entry: { kind: "directory" } }
      : { kind: "missing" };
  },
};
const rule = (permission: string, pattern: string, action: "allow" | "ask" | "deny"): OpenCodePermissionRule => ({
  permission,
  pattern,
  action,
});
const access = (path: string | null, operation: "read" | "write" = "write"): HarnessFileAccessRequest => ({
  path,
  operation,
  effect: operation === "read" ? "read" : "truncate",
  cwd: "/workspace",
  span: { start: 0, end: 1 },
});
function sdk(rules: readonly OpenCodePermissionRule[], agent = "build", permission: unknown = []): PermissionClient {
  return {
    app: {
      agents: async () => ({
        data: [
          { name: agent, permission: rules },
          { name: "other", permission: [rule("*", "*", "allow")] },
        ],
      }),
    },
    session: {
      get: async () => ({ data: { permission } }),
      messages: async () => ({
        data: [{ info: { role: "assistant", agent }, parts: [{ type: "tool", callID: "call" }] }],
      }),
    },
  };
}

function contextFromSdk(client: PermissionClient, directory = "/workspace", worktree?: string) {
  return {
    location: { directory, ...(worktree === undefined ? {} : { worktree }) },
    agent: {
      list: async () => responseData(await client.app?.agents({ query: { directory }, directory })) ?? [],
    },
    session: {
      get: async (input: unknown) => responseData(await client.session?.get(input)) ?? {},
      context: async (input: unknown) => responseData(await client.session?.messages(input)) ?? [],
    },
  };
}

function responseData(value: unknown): unknown {
  return typeof value === "object" && value !== null && !("error" in value) && "data" in value ? value.data : undefined;
}

test("evaluateOpenCodePermission matches wildcards, escapes regex metacharacters, and uses the last matching rule", () => {
  expect(
    evaluateOpenCodePermission("edit", "dir/file.txt", [rule("*", "*", "allow"), rule("edit", "dir/f?le.*", "ask")]),
  ).toBe("ask");
  expect(
    evaluateOpenCodePermission("edit", "dir/file.txt", [rule("edit", "dir/f?le.*", "deny"), rule("*", "*", "allow")]),
  ).toBe("allow");
  expect(evaluateOpenCodePermission("read", "dir/file.txt", [rule("edit", "*", "deny")])).toBe("ask");

  const literalMeta = "dir/file.+(1)[a]{2}$^|txt";
  expect(evaluateOpenCodePermission("edit", literalMeta, [rule("edit", literalMeta, "allow")])).toBe("allow");
  expect(evaluateOpenCodePermission("edit", "dir/fileX+(1)[a]{2}$^|txt", [rule("edit", literalMeta, "allow")])).toBe(
    "ask",
  );

  expect(evaluateOpenCodePermission("edit", "line1\nline2", [rule("edit", "line1*line2", "allow")])).toBe("allow");
  expect(evaluateOpenCodePermission("edit", "dir\\sub\\file.txt", [rule("edit", "dir/sub/*", "allow")])).toBe("allow");
  expect(evaluateOpenCodePermission("edit", "dir/sub/file.txt", [rule("edit", "dir\\sub\\*", "allow")])).toBe("allow");

  const trailingSpaceWildcard = [rule("bash", "git status *", "allow")];
  expect(evaluateOpenCodePermission("bash", "git status", trailingSpaceWildcard)).toBe("allow");
  expect(evaluateOpenCodePermission("bash", "git status --short", trailingSpaceWildcard)).toBe("allow");
  expect(evaluateOpenCodePermission("bash", "git status-extra", trailingSpaceWildcard)).toBe("ask");
});

test("native read/edit rules use worktree-relative resources and last matching rule", async () => {
  for (const [action, expected] of [
    ["allow", "allow"],
    ["ask", "defer"],
    ["deny", "deny"],
  ] as const) {
    const client = sdk([rule("*", "*", "allow"), rule("edit", "out", action), rule("read", "input", "deny")]);
    const checker = createOpenCodeFilePermissions(client, {
      sessionID: "session",
      callID: "call",
      directory: "/workspace",
    });
    expect(await checker.check(access("/workspace/out"))).toBe(expected);
    expect(await checker.check(access("/workspace/unrestricted"))).toBe("allow");
    expect(await checker.check(access("/workspace/input", "read"))).toBe("deny");
  }
});

test("native external-directory ask/deny checks are independent of file modification allow", async () => {
  for (const [action, expected] of [
    ["allow", "allow"],
    ["ask", "defer"],
    ["deny", "deny"],
  ] as const) {
    const client = sdk([
      rule("*", "*", "allow"),
      rule("external_directory", "/external/*", action),
      rule("external_directory", "/workspace2/*", action),
    ]);
    const checker = createOpenCodeFilePermissions(client, {
      sessionID: "session",
      callID: "call",
      directory: "/workspace",
    });
    expect(await checker.check(access("/external/out"))).toBe(expected);
    expect(await checker.check(access("/workspace/../external/out"))).toBe(expected);
    expect(await checker.check(access("/external/./out"))).toBe(expected);
    expect(await checker.check(access("/workspace2/out"))).toBe(expected);
    expect(await checker.check(access("/workspace/out"))).toBe("allow");
  }
});

test("/dev/null goes through native modification and external-directory rules", async () => {
  for (const [action, expected] of [
    ["allow", "allow"],
    ["ask", "defer"],
    ["deny", "deny"],
  ] as const) {
    const checker = createOpenCodeFilePermissions(sdk([rule("*", "*", "allow"), rule("edit", "../dev/null", action)]), {
      sessionID: "session",
      callID: "call",
      directory: "/workspace",
    });
    expect(await checker.check(access("/dev/null"))).toBe(expected);
  }
  const checker = createOpenCodeFilePermissions(
    sdk([rule("*", "*", "allow"), rule("external_directory", "/dev/*", "ask")]),
    { sessionID: "session", callID: "call", directory: "/workspace" },
  );
  expect(await checker.check(access("/dev/null"))).toBe("defer");
});

test("native context uses the exact originating assistant agent, appends session rules, and caches lookups per call", async () => {
  let agentCalls = 0;
  let getCalls = 0;
  let messageCalls = 0;
  const base = sdk([rule("*", "*", "allow"), rule("edit", "*", "deny")], "plan", [rule("read", "*", "ask")]);
  const client: PermissionClient = {
    app: {
      agents: async (options) => {
        agentCalls++;
        return base.app!.agents(options);
      },
    },
    session: {
      get: async (options) => {
        getCalls++;
        return base.session!.get(options);
      },
      messages: async (options) => {
        messageCalls++;
        return base.session!.messages(options);
      },
    },
  };
  const checker = createOpenCodeFilePermissions(client, {
    sessionID: "session",
    callID: "call",
    directory: "/workspace",
  });
  expect(await checker.check(access("/workspace/out"))).toBe("deny");
  expect(await checker.check(access("/workspace/out", "read"))).toBe("defer");
  expect([agentCalls, getCalls, messageCalls]).toEqual([1, 1, 1]);
});

test("missing native context, SDK errors, ambiguous call IDs, unknown shapes, and invalid paths defer", async () => {
  const client = sdk([rule("*", "*", "allow")]);
  const duplicateCallMessages = [
    { info: { role: "assistant", agent: "build" }, parts: [{ type: "tool", callID: "call" }] },
    { info: { role: "assistant", agent: "build" }, parts: [{ type: "tool", callID: "call" }] },
  ];
  const variants: Array<PermissionClient | undefined> = [
    undefined,
    {},
    sdk([rule("*", "*", "allow")], "build", {}),
    { ...client, app: { agents: async () => ({ error: "bad request", data: [] }) } },
    { ...client, app: { agents: async () => ({ data: [{ name: "build", permission: { edit: "allow" } }] }) } },
    { ...client, session: { ...client.session!, messages: async () => ({ data: [] }) } },
    { ...client, session: { ...client.session!, messages: async () => ({ data: duplicateCallMessages }) } },
    {
      ...client,
      app: {
        agents: async () => {
          throw new Error("offline");
        },
      },
    },
  ];
  for (const variant of variants) {
    const checker = createOpenCodeFilePermissions(variant, {
      sessionID: "session",
      callID: "call",
      directory: "/workspace",
    });
    expect(await checker.check(access("/workspace/out"))).toBe("defer");
  }

  expect(await createOpenCodeFilePermissions(client, { directory: "/workspace" }).check(access("/workspace/out"))).toBe(
    "defer",
  );

  const validChecker = createOpenCodeFilePermissions(client, {
    sessionID: "session",
    callID: "call",
    directory: "/workspace",
  });
  expect(await validChecker.check(access(null))).toBe("defer");
  expect(await validChecker.check(access("/workspace/bad\0path"))).toBe("defer");

  for (const invalidContext of [
    { sessionID: "session", callID: "call", directory: "/workspace\0bad" },
    { sessionID: "session", callID: "call", directory: "/workspace", worktree: "relative/worktree" },
    { sessionID: "session", callID: "call", directory: "/workspace", worktree: "/worktree\0bad" },
  ]) {
    expect(await createOpenCodeFilePermissions(client, invalidContext).check(access("/workspace/out"))).toBe("defer");
  }
});

test("worktree containment exempts in-worktree paths outside directory while root worktree stays external", async () => {
  for (const worktree of ["/", "/./", "//"]) {
    const checker = createOpenCodeFilePermissions(
      sdk([rule("*", "*", "allow"), rule("external_directory", "/external/*", "deny")]),
      { sessionID: "session", callID: "call", directory: "/workspace", worktree },
    );
    expect(await checker.check(access("/external/out")), worktree).toBe("deny");
    expect(await checker.check(access("/workspace/out")), worktree).toBe("allow");
  }

  const monorepoChecker = createOpenCodeFilePermissions(
    sdk([rule("*", "*", "allow"), rule("external_directory", "*", "deny")]),
    { sessionID: "session", callID: "call", directory: "/repo/packages/app", worktree: "/repo" },
  );
  expect(await monorepoChecker.check(access("/repo/shared/out"))).toBe("allow");
  expect(await monorepoChecker.check(access("/outside/out"))).toBe("deny");
});

test("lexically external paths stay external regardless of a symlink's observed or changed target", async () => {
  const root = mkdtempSync(join(tmpdir(), "safety-core-lexical-files-"));
  try {
    const directory = join(root, "workspace");
    const external = join(root, "external");
    const other = join(root, "other");
    for (const path of [directory, external, other]) {
      mkdirSync(path);
    }
    const link = join(external, "link");
    const checker = createOpenCodeFilePermissions(
      sdk([rule("*", "*", "allow"), rule("external_directory", `${external}/*`, "deny")]),
      { sessionID: "session", callID: "call", directory },
    );
    symlinkSync(directory, link);
    expect(await checker.check(access(join(link, "out")))).toBe("deny");
    unlinkSync(link);
    symlinkSync(other, link);
    expect(await checker.check(access(join(link, "out")))).toBe("deny");
    unlinkSync(link);
    expect(await checker.check(access(join(link, "out")))).toBe("deny");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("file permission resources are lexical identities, not filesystem-existence or target proofs", async () => {
  const checker = createOpenCodeFilePermissions(sdk([rule("*", "*", "allow"), rule("edit", "out", "deny")]), {
    sessionID: "session",
    callID: "call",
    directory: "/workspace",
  });
  expect(await checker.check(access("/workspace/link/../out"))).toBe("deny");
  expect(await checker.check(access("/workspace/nonexistent-parent/out"))).toBe("allow");
  expect(await checker.check(access("relative/out"))).toBe("defer");
  const unknownRoot = createOpenCodeFilePermissions(sdk([rule("*", "*", "allow")]), {
    sessionID: "session",
    callID: "call",
    directory: "relative/workspace",
  });
  expect(await unknownRoot.check(access("/workspace/out"))).toBe("defer");
});

test("OpenCode V2 preserves redirect permission decisions through tool and permission hooks", async () => {
  for (const [action, expected] of [
    ["allow", "allow"],
    ["ask", "ask"],
    ["deny", "deny"],
  ] as const) {
    const client = sdk([rule("*", "*", "allow"), rule("edit", "sub/out", action)]);
    const policy = await createOpenCodeTestRuntime(
      { runtime, evaluatePolicies, executableFilesystem: filesystem },
      contextFromSdk(client),
    );
    const tool = toolEvent("shell", "session", "call", { command: "foo >out", workdir: "sub" });
    if (action === "deny") {
      await expect(policy.before(tool)).rejects.toThrow("harness denied");
    } else {
      await policy.before(tool);
      const permission = permissionEvent("session", "call");
      // Native command-prefix patterns must not discard original redirects
      // or the per-call workdir when making the policy decision.
      await policy.evaluatePermission(permission);
      expect(permission.effect).toBe(expected);
      policy.after(tool);
    }
  }
});

test("host-provided file checker gets actual per-call cwd and cannot override command denial", async () => {
  const requests: HarnessFileAccessRequest[] = [];
  const policy = await createOpenCodeTestRuntime(
    {
      runtime,
      evaluatePolicies,
      filePermissions: () => ({
        check: (request) => {
          requests.push(request);
          return "ask";
        },
      }),
    },
    openCodeContext("/workspace"),
  );
  await policy.before(toolEvent("shell", "s", "c", { command: "foo >out", workdir: "/external" }));
  expect(requests[0]).toMatchObject({ path: "/external/out", cwd: "/external" });
  let checked = 0;
  const deniedRuntime = {
    ...runtime,
    policySet: {
      ...runtime.policySet,
      policies: [{ ...commandPolicy, evaluate: () => ({ kind: "deny", reason: [] }) }],
    },
  } as LoadedPolicyRuntime;
  const denied = await createOpenCodeTestRuntime(
    {
      runtime: deniedRuntime,
      evaluatePolicies,
      filePermissions: () => ({
        check: () => {
          checked++;
          return "allow";
        },
      }),
    },
    openCodeContext("/workspace"),
  );
  await expect(denied.before(toolEvent("shell", "s", "c", { command: "foo >out" }))).rejects.toThrow();
  expect(checked).toBe(0);
});
