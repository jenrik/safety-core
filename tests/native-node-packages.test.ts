import { afterAll, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { nixPatchedGrammarSha256, patchedGrammarSha256 } from "../scripts/build-bash-grammar.ts";

const root = resolve(import.meta.dir, "..");
const packageDirectories = ["core", "opencode-v1", "pi", "claude-code"] as const;
const generatedTarballs: string[] = [];
const packedTarballs = new Map<(typeof packageDirectories)[number], string>();

function run(command: string, args: readonly string[], cwd: string, input?: string): string {
  const result = spawnSync(command, args, { cwd, encoding: "utf8", input });
  if (result.status !== 0) {
    throw new Error(`${command} ${args.join(" ")} failed:\n${result.stderr || result.stdout}`);
  }
  return result.stdout;
}

function pack(packageName: (typeof packageDirectories)[number]): string {
  const existing = packedTarballs.get(packageName);
  if (existing) {
    return existing;
  }
  const directory = join(root, "packages", packageName);
  const output = run("npm", ["pack", "--json"], directory);
  const filename = JSON.parse(output)[0]?.filename;
  if (typeof filename !== "string") {
    throw new Error(`npm pack did not produce ${packageName}`);
  }
  const tarball = join(directory, filename);
  generatedTarballs.push(tarball);
  packedTarballs.set(packageName, tarball);
  return tarball;
}

function readTarballFile(tarball: string, path: string): Buffer {
  const result = spawnSync("tar", ["-xOf", tarball, path], { maxBuffer: 2_000_000 });
  if (result.status !== 0) {
    throw new Error(`tar -xOf ${path} failed: ${result.stderr.toString()}`);
  }
  return result.stdout;
}

afterAll(() => {
  for (const tarball of generatedTarballs) {
    rmSync(tarball, { force: true });
  }
});

test("packed native packages exclude policy sources", () => {
  for (const packageName of packageDirectories) {
    const entries = run("tar", ["-tf", pack(packageName)], root)
      .trim()
      .split("\n");
    expect(entries).not.toContain("package/policies/");
    expect(entries.some((entry) => /(^|\/)policies\/|\.policy\.(?:[cm]?[jt]s|json)$/u.test(entry))).toBe(false);
  }
}, 30_000);

test("Pi packages declare one native extension and keep host modules development-only", () => {
  const manifest = JSON.parse(
    run(
      "node",
      [
        "--input-type=module",
        "--eval",
        `
    import manifest from "./packages/pi/package.json" with { type: "json" };
    console.log(JSON.stringify(manifest));
  `,
      ],
      root,
    ),
  );
  expect(manifest.pi).toEqual({ extensions: ["./extensions/extension.js"] });
  expect(manifest.dependencies).toEqual({ "@safety-core/core": "0.0.0" });
  expect(Object.keys(manifest.devDependencies).sort()).toEqual([
    "@earendil-works/pi-ai",
    "@earendil-works/pi-coding-agent",
    "@earendil-works/pi-tui",
    "typebox",
  ]);
});

test("core package declares the safety-core executable", () => {
  const manifest = JSON.parse(
    run(
      "node",
      [
        "--input-type=module",
        "--eval",
        `
    import manifest from "./packages/core/package.json" with { type: "json" };
    console.log(JSON.stringify(manifest));
  `,
      ],
      root,
    ),
  );
  expect(manifest.bin).toEqual({ "safety-core": "./dist/cli.js" });
});

test("packed core includes the reproducibly generated patched Bash grammar", () => {
  const wasm = readTarballFile(pack("core"), "package/tree-sitter-bash.wasm");
  expect([patchedGrammarSha256, nixPatchedGrammarSha256]).toContain(createHash("sha256").update(wasm).digest("hex"));
});

test("packed packages install and expose the OpenCode v1 server and TUI forms; property: core CLI rejects 1,024 unsupported commands", () => {
  const core = pack("core");
  const opencode = pack("opencode-v1");
  const pi = pack("pi");
  const claude = pack("claude-code");
  const installation = mkdtempSync(join(tmpdir(), "safety-core-native-package-"));
  try {
    run("npm", ["init", "--yes"], installation);
    run("npm", ["install", "--ignore-scripts", "--no-audit", "--no-fund", core, opencode, pi, claude], installation);
    const result = run(
      "node",
      [
        "--input-type=module",
        "--eval",
        `
      import server from "@safety-core/opencode-v1/server";
      import tui from "@safety-core/opencode-v1/tui";
      import { initBundledBashParser, parseBashProgram } from "@safety-core/core";
      await initBundledBashParser();
      const parsed = parseBashProgram("printf package-installed");
      console.log(JSON.stringify({
        id: server.id,
        server: typeof server.server,
        tuiId: tui.id,
        tui: typeof tui.tui,
        hasTool: "tool" in tui,
        parsed: parsed.kind,
      }));
    `,
      ],
      installation,
    );
    expect(JSON.parse(result)).toEqual({
      id: "safety-core.policy-reload",
      server: "function",
      tuiId: "safety-core.policy-reload",
      tui: "function",
      hasTool: false,
      parsed: "program",
    });
    expect(
      run(
        join(installation, "node_modules", ".bin", "safety-core-claude-github-raw-redirect"),
        [],
        installation,
        JSON.stringify({
          hook_event_name: "PreToolUse",
          tool_name: "WebFetch",
          tool_input: { url: "https://api.github.com/user" },
        }),
      ),
    ).toContain('"permissionDecision":"deny"');
    const cli = spawnSync(join(installation, "node_modules", ".bin", "safety-core"), ["validate"], {
      cwd: installation,
      encoding: "utf8",
      env: { ...process.env, SAFETY_CORE_CONFIG_HOME: join(installation, "missing-config") },
    });
    expect(cli.status).toBe(1);
    expect(cli.stderr).toContain("config.json");
    const standalonePolicy = join(installation, "standalone.policy.json");
    writeFileSync(
      standalonePolicy,
      JSON.stringify({
        language: "safety-core/bash-policy-v1",
        layer: "permission",
        select: [{ kind: "invocation" }],
        registers: {},
        start: "start",
        states: {
          start: {
            cases: [],
            default: { decision: "ignore" },
            end: { decision: "allow", reason: ["standalone allow"] },
          },
        },
      }),
    );
    const standaloneValidation = spawnSync(
      join(installation, "node_modules", ".bin", "safety-core"),
      ["policy", "validate", standalonePolicy],
      {
        cwd: installation,
        encoding: "utf8",
        env: { PATH: process.env.PATH ?? "" },
      },
    );
    expect(standaloneValidation.status).toBe(0);
    expect(standaloneValidation.stdout).toBe(`${standalonePolicy}: valid\n`);
    const policyUnderTest = join(installation, "package.policy.mjs");
    const policyTest = join(installation, "package.policy.test.ts");
    writeFileSync(
      policyUnderTest,
      `export default Object.freeze({ apiVersion: 1, layer: "permission", select: Object.freeze([{ kind: "invocation", environmentIndependent: true }]), evaluate: (event) => event.kind === "invocation" && event.executable?.kind === "known" && event.executable.value === "package-command" ? { kind: "allow", reason: [{ kind: "literal", value: "package test" }] } : { kind: "ignore" } });\n`,
    );
    writeFileSync(
      policyTest,
      `import { expect } from "bun:test";\npolicyTest.test("uses the packaged setup", ({ evaluate }) => expect(evaluate("package-command").decision).toBe("allow"));\n`,
    );
    const packagedPolicyTest = spawnSync(
      join(installation, "node_modules", ".bin", "safety-core"),
      ["test", policyTest],
      {
        cwd: installation,
        encoding: "utf8",
        env: { ...process.env },
      },
    );
    expect(packagedPolicyTest.status).toBe(0);
    const bashHook = spawnSync(join(installation, "node_modules", ".bin", "safety-core-claude-bash-policy"), [], {
      cwd: installation,
      encoding: "utf8",
      input: JSON.stringify({
        hook_event_name: "PreToolUse",
        tool_name: "Bash",
        tool_input: { command: "printf package-installed" },
        session_id: "missing",
        cwd: installation,
      }),
    });
    expect(bashHook.status).toBe(2);
    expect(bashHook.stderr).toContain("SessionStart must establish it before PreToolUse");

    run(
      "node",
      [
        "--input-type=module",
        "--eval",
        `
      import { main } from "@safety-core/core/cli";
      for (let seed = 0; seed < 1024; seed++) {
        try {
          await main(["unsupported-command-" + seed]);
          throw new Error("seed " + seed + " unexpectedly succeeded");
        } catch (error) {
          if (!(error instanceof Error) || error.code !== "commander.unknownCommand") throw error;
        }
      }
    `,
      ],
      installation,
    );
  } finally {
    rmSync(installation, { force: true, recursive: true });
  }
}, 30_000);

test("packed Pi extension retains TUI-only settings and secret-read contracts", () => {
  const core = pack("core");
  const pi = pack("pi");
  const installation = mkdtempSync(join(tmpdir(), "safety-core-pi-package-"));
  try {
    run("npm", ["init", "--yes"], installation);
    run("npm", ["install", "--ignore-scripts", "--no-audit", "--no-fund", core, pi], installation);
    writePiHostStubs(installation);
    const result = run(
      "node",
      [
        "--input-type=module",
        "--eval",
        `
      import { createPiExtension, resolvePiSessionSettings } from "@safety-core/pi/extensions/extension.js";
      const handlers = new Map();
      const commands = new Map();
      const tools = [];
      const notices = [];
      createPiExtension({
        on: (name, handler) => handlers.set(name, handler),
        registerTool: (tool) => tools.push(tool.name),
        registerCommand: (name, command) => commands.set(name, command),
        appendEntry() {},
      }, {
        runtime: Promise.resolve({ config: { pi: { autoApprove: false, showFullCommand: true } } }),
        evaluatePolicies: () => ({ decision: "defer", analysis: { complete: false }, events: [], traces: [] }),
      });
      await handlers.get("session_start")({}, { cwd: process.cwd() });
      const read = await handlers.get("tool_call")({ toolName: "read", input: { path: "credentials.json" } }, { ui: { notify() {} } });
      await commands.get("safety-core").handler("", { mode: "json", ui: { notify: (message, level) => notices.push([message, level]) } });
      for (let seed = 0; seed < 1024; seed++) {
        const entries = Array.from({ length: 1 + seed % 16 }, (_, index) => ({
          type: "custom", customType: "safety-core-pi-settings",
          data: { autoApprove: (seed + index) % 2 === 0, judgeModel: (seed + index) % 3 === 0 ? null : "provider/model-" + seed + "-" + index, showFullCommand: (seed + index) % 2 === 1 },
        }));
        const last = entries.at(-1).data;
        const settings = resolvePiSessionSettings(entries, { autoApprove: false, judgeModel: "configured/model", showFullCommand: true });
        if (settings.autoApprove !== last.autoApprove || settings.judgeModel !== (last.judgeModel ?? undefined) || settings.showFullCommand !== last.showFullCommand) throw new Error("seed " + seed);
      }
      console.log(JSON.stringify({ tools, commands: [...commands.keys()], read, notices }));
    `,
      ],
      installation,
    );
    expect(JSON.parse(result)).toEqual({
      tools: ["bash"],
      commands: ["safety-core"],
      read: { block: true, reason: expect.stringContaining("This file appears to contain secret values") },
      notices: [["/safety-core requires TUI mode", "error"]],
    });
  } finally {
    rmSync(installation, { force: true, recursive: true });
  }
}, 30_000);

test("property: both native OpenCode exports retain their distinct contracts across 1,024 checks", async () => {
  const server = (await import("@safety-core/opencode-v1/server")).default;
  const tui = (await import("@safety-core/opencode-v1/tui")).default;
  for (let seed = 0; seed < 1_024; seed++) {
    const plugin = seed % 2 === 0 ? server : tui;
    expect(plugin.id, `seed ${seed}`).toBe("safety-core.policy-reload");
    expect("server" in plugin, `seed ${seed}`).toBe(seed % 2 === 0);
    expect("tui" in plugin, `seed ${seed}`).toBe(seed % 2 === 1);
    expect("tool" in plugin, `seed ${seed}`).toBe(false);
  }
});

function writePiHostStubs(installation: string): void {
  writeModule(
    installation,
    "@earendil-works/pi-coding-agent",
    `
    export const createBashTool = () => ({ execute() {} });
    export const getSettingsListTheme = () => ({});
  `,
  );
  writeModule(
    installation,
    "@earendil-works/pi-tui",
    `
    export class Container { addChild() {} render() { return []; } invalidate() {} }
    export class SettingsList { constructor() {} handleInput() {} }
    export class Text {}
  `,
  );
  writeModule(
    installation,
    "typebox",
    `
    export const Type = { Object: (value) => value, String: () => ({}), Optional: (value) => value, Number: () => ({}) };
  `,
  );
}

function writeModule(installation: string, name: string, source: string): void {
  const directory = join(installation, "node_modules", ...name.split("/"));
  mkdirSync(directory, { recursive: true });
  writeFileSync(join(directory, "package.json"), JSON.stringify({ name, type: "module", exports: "./index.js" }));
  writeFileSync(join(directory, "index.js"), source);
}
