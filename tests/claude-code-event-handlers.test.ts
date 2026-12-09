import { expect, test } from "bun:test";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createPermissionPromptServer } from "../packages/core/src/index.ts";

function runHook(path: string, input: unknown, env: NodeJS.ProcessEnv = process.env) {
  return spawnSync(process.execPath, [path], {
    cwd: process.cwd(),
    input: JSON.stringify(input),
    encoding: "utf8",
    env,
  });
}

function runHookAsync(
  path: string,
  input: unknown,
  env: NodeJS.ProcessEnv,
): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [path], { cwd: process.cwd(), env });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => (stdout += chunk));
    child.stderr.on("data", (chunk) => (stderr += chunk));
    child.once("error", reject);
    child.once("close", (status) => resolve({ status, stdout, stderr }));
    child.stdin.end(JSON.stringify(input));
  });
}

test("Claude secrets handler retains session context and direct Read exit-2 blocks", () => {
  const home = mkdtempSync(join(tmpdir(), "safety-core-claude-secrets-"));
  try {
    const session = runHook(
      "packages/claude-code/secrets_policy.ts",
      { hook_event_name: "SessionStart" },
      { ...process.env, HOME: home },
    );
    expect(session.status).toBe(0);
    expect(session.stdout).toContain("secret");

    const read = runHook(
      "packages/claude-code/secrets_policy.ts",
      {
        hook_event_name: "PreToolUse",
        tool_name: "Read",
        tool_input: { file_path: "credentials.json" },
      },
      { ...process.env, HOME: home },
    );
    expect(read.status).toBe(2);
    expect(read.stdout).toBe("");
    expect(read.stderr).toContain("credentials.json");

    const bash = runHook(
      "packages/claude-code/secrets_policy.ts",
      {
        hook_event_name: "PreToolUse",
        tool_name: "Bash",
        tool_input: { command: "cat credentials.json" },
      },
      { ...process.env, HOME: home },
    );
    expect(bash.status).toBe(0);
    expect(bash.stdout).toBe("");
  } finally {
    rmSync(home, { force: true, recursive: true });
  }
});

test("Claude SessionStart creates the immutable policy manifest before Bash callbacks", () => {
  const root = mkdtempSync(join(tmpdir(), "safety-core-claude-session-start-"));
  const home = join(root, "home");
  const state = join(root, "state");
  const policy = join(root, "policy.policy.mjs");
  try {
    mkdirSync(join(home, "safety-core"), { recursive: true });
    writeFileSync(
      policy,
      `export default Object.freeze({ apiVersion: 1, layer: "permission", select: Object.freeze([]), evaluate: () => ({ kind: "ignore" }) });\n`,
    );
    writeFileSync(
      join(home, "safety-core", "config.json"),
      JSON.stringify({
        version: 1,
        policies: [policy],
        projectPolicies: { mode: "disabled" },
        bashAnalysis: { maxFunctionDepth: 8, maxNestedScriptDepth: 8, maxSteps: 100, maxWorkItems: 100 },
      }),
    );
    const preToolUse = runHook(
      "packages/claude-code/bash_policy.ts",
      {
        hook_event_name: "PreToolUse",
        tool_name: "Bash",
        tool_input: { command: "cat credentials.json" },
        session_id: "session-start",
        cwd: root,
      },
      { ...process.env, SAFETY_CORE_CONFIG_HOME: home, SAFETY_CORE_STATE_HOME: state },
    );
    expect(preToolUse.status).toBe(2);
    expect(preToolUse.stderr).toContain("SessionStart must establish it before PreToolUse");
    const session = runHook(
      "packages/claude-code/bash_policy.ts",
      {
        hook_event_name: "SessionStart",
        session_id: "session-start",
        cwd: root,
      },
      { ...process.env, SAFETY_CORE_CONFIG_HOME: home, SAFETY_CORE_STATE_HOME: state },
    );
    expect(session.status).toBe(0);
    const manifests = join(state, "safety-core", "claude-policy-sessions");
    expect(existsSync(manifests)).toBeTrue();
    const names = readdirSync(manifests);
    expect(names).toHaveLength(1);
    expect(JSON.parse(readFileSync(join(manifests, names[0]!), "utf8"))).toMatchObject({
      version: 1,
      sessionID: "session-start",
      cwd: root,
      configurations: [{ canonicalPath: join(home, "safety-core", "config.json"), sha256: expect.any(String) }],
      sources: [{ canonicalPath: policy, sha256: expect.any(String) }],
    });
    const establishedPreToolUse = runHook(
      "packages/claude-code/bash_policy.ts",
      {
        hook_event_name: "PreToolUse",
        tool_name: "Bash",
        tool_input: { command: "cat credentials.json" },
        session_id: "session-start",
        cwd: root,
      },
      { ...process.env, SAFETY_CORE_CONFIG_HOME: home, SAFETY_CORE_STATE_HOME: state },
    );
    expect(establishedPreToolUse.status).toBe(0);
    expect(establishedPreToolUse.stdout).toBe("");
  } finally {
    rmSync(root, { force: true, recursive: true });
  }
});

test("Claude forwards deferred nested Bash permissions to the Pi root socket", async () => {
  const root = mkdtempSync(join(tmpdir(), "safety-core-claude-prompt-forward-"));
  const home = join(root, "home");
  const state = join(root, "state");
  const prompts: string[] = [];
  const server = await createPermissionPromptServer(async (request) => {
    prompts.push(request.message);
    return true;
  });
  const env = {
    ...process.env,
    HOME: home,
    SAFETY_CORE_CONFIG_HOME: home,
    SAFETY_CORE_STATE_HOME: state,
    SAFETY_CORE_PROMPT_SOCKET: server.path,
    SAFETY_CORE_PROMPT_ROOT_PID: "root-pi-process",
  };
  try {
    mkdirSync(join(home, "safety-core"), { recursive: true });
    writeFileSync(
      join(home, "safety-core", "config.json"),
      JSON.stringify({
        version: 1,
        policies: [],
        projectPolicies: { mode: "disabled" },
        bashAnalysis: { maxFunctionDepth: 8, maxNestedScriptDepth: 8, maxSteps: 100, maxWorkItems: 100 },
      }),
    );
    const session = await runHookAsync(
      "packages/claude-code/bash_policy.ts",
      { hook_event_name: "SessionStart", session_id: "nested-prompt", cwd: root },
      env,
    );
    expect(session.status).toBe(0);
    const preToolUse = await runHookAsync(
      "packages/claude-code/bash_policy.ts",
      {
        hook_event_name: "PreToolUse",
        tool_name: "Bash",
        tool_input: { command: "uncovered-nested-command" },
        session_id: "nested-prompt",
        cwd: root,
      },
      env,
    );
    expect(preToolUse.status).toBe(0);
    expect(preToolUse.stdout).toContain('"permissionDecision":"allow"');
    expect(prompts).toEqual([expect.stringContaining("uncovered-nested-command")]);
  } finally {
    await server.close();
    rmSync(root, { force: true, recursive: true });
  }
});

test("Claude GitHub handler limits parsing and fallback enforcement to WebFetch", () => {
  const webFetch = runHook("packages/claude-code/github_raw_redirect.ts", {
    hook_event_name: "PreToolUse",
    tool_name: "WebFetch",
    tool_input: { url: "https://api.github.com/user" },
  });
  expect(webFetch.status).toBe(0);
  expect(webFetch.stdout).toContain('"permissionDecision":"deny"');
  expect(webFetch.stderr).toBe("");

  const canary = "safety-core-auth-canary";
  const redacted = runHook("packages/claude-code/github_raw_redirect.ts", {
    hook_event_name: "PreToolUse",
    tool_name: "WebFetch",
    tool_input: { url: `https://API.GITHUB.COM/user?access_token=${canary}#${canary}` },
  });
  expect(redacted.stdout).toContain('"permissionDecision":"deny"');
  expect(redacted.stdout).not.toContain(canary);

  const malformed = spawnSync(process.execPath, ["packages/claude-code/github_raw_redirect.ts"], {
    cwd: process.cwd(),
    input: "not-json https://raw.githubusercontent.com/acme/widgets/main/README.md",
    encoding: "utf8",
  });
  expect(malformed.status).toBe(0);
  expect(malformed.stdout).toContain('"permissionDecision":"deny"');

  const postTool = runHook("packages/claude-code/github_raw_redirect.ts", {
    hook_event_name: "PostToolUse",
    tool_name: "WebFetch",
    tool_input: { url: "https://api.github.com/user" },
  });
  expect(postTool.status).toBe(0);
  expect(postTool.stdout).toBe("");
});

test("Claude PostToolUse secret reminder emits only additional context", () => {
  const result = runHook("packages/claude-code/secret_command_reminder.ts", {
    hook_event_name: "PostToolUse",
    tool_name: "Bash",
    tool_input: { command: "kubectl get Secret application" },
  });
  expect(result.status).toBe(0);
  expect(JSON.parse(result.stdout)).toEqual({
    hookSpecificOutput: {
      hookEventName: "PostToolUse",
      additionalContext: expect.any(String),
    },
  });
  expect(result.stderr).toBe("");
});
