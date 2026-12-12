import { afterAll, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  nixPatchedGrammarSha256,
  patchedGrammarSha256,
  previousPatchedGrammarSha256,
} from "../../../scripts/build-bash-grammar.ts";
import {
  cleanupPackedPackages,
  packPackage as pack,
  repositoryRoot as root,
  run,
  writePiHostStubs,
} from "./helpers/native-packages.ts";

const packageDirectories = ["core", "pi", "opencode"] as const;

function readTarballFile(tarball: string, path: string): Buffer {
  const result = spawnSync("tar", ["-xOf", tarball, path], { maxBuffer: 2_000_000 });
  if (result.status !== 0) {
    throw new Error(`tar -xOf ${path} failed: ${result.stderr.toString()}`);
  }
  return result.stdout;
}

afterAll(cleanupPackedPackages);

// Packed adapters ship engine code only. Policy sources stay in the Nix
// distribution, so the policy collection and any declarative or trusted-code
// policy artifact must never appear in a tarball.
const PACKED_POLICY_SOURCE = /(^|\/)policies\/(?:dsl|code)\/|\.policy\.(?:json|mjs|ts)$/u;

test("packed native packages exclude policy sources", () => {
  for (const packageName of packageDirectories) {
    const entries = run("tar", ["-tf", pack(packageName)], root)
      .trim()
      .split("\n");
    expect(entries).not.toContain("package/policies/");
    expect(entries.filter((entry) => PACKED_POLICY_SOURCE.test(entry))).toEqual([]);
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
  expect(manifest.pi).toEqual({ extensions: ["./extension.ts"] });
  expect(manifest.files).toEqual(["extension.ts", "src"]);
  expect(manifest.dependencies).toEqual({ "@safety-core/core": "0.0.0" });
  expect(Object.keys(manifest.devDependencies).sort()).toEqual([
    "@earendil-works/pi-ai",
    "@earendil-works/pi-coding-agent",
    "@earendil-works/pi-tui",
    "typebox",
  ]);
});

test("core package declares its executable and vendors the grammar source", () => {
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
  const rootManifest = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  const lock = JSON.parse(readFileSync(join(root, "package-lock.json"), "utf8"));
  expect(rootManifest.dependencies["tree-sitter-bash"]).toBeUndefined();
  expect(manifest.dependencies["tree-sitter-bash"]).toBeUndefined();
  expect(manifest.devDependencies?.["tree-sitter-bash"]).toBeUndefined();
  expect(lock.packages["node_modules/tree-sitter-bash"]).toBeUndefined();
  for (const file of ["LICENSE", "grammar.js", "tree-sitter.json", "src/scanner.c", "src/tree_sitter/parser.h"]) {
    expect(existsSync(join(root, "packages", "core", "vendor", "tree-sitter-bash", file))).toBe(true);
  }
});

test("packed core includes the reproducibly generated patched Bash grammar", () => {
  const wasm = readTarballFile(pack("core"), "package/tree-sitter-bash.wasm");
  expect([patchedGrammarSha256, previousPatchedGrammarSha256, nixPatchedGrammarSha256]).toContain(
    createHash("sha256").update(wasm).digest("hex"),
  );
});

test("packed packages install; property: core CLI rejects 1,024 unsupported commands", () => {
  const core = pack("core");
  const pi = pack("pi");
  const installation = mkdtempSync(join(tmpdir(), "safety-core-native-package-"));
  try {
    run("npm", ["init", "--yes"], installation);
    run("npm", ["install", "--ignore-scripts", "--no-audit", "--no-fund", core, pi], installation);
    expect(existsSync(join(installation, "node_modules", "tree-sitter-bash"))).toBe(false);
    const result = run(
      "node",
      [
        "--input-type=module",
        "--eval",
        `
      import { initBundledBashParser, parseBashProgram } from "@safety-core/core";
      await initBundledBashParser();
      const parsed = parseBashProgram("printf package-installed");
      console.log(JSON.stringify({ parsed: parsed.kind }));
    `,
      ],
      installation,
    );
    expect(JSON.parse(result)).toEqual({ parsed: "program" });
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
      "bun",
      [
        "--eval",
        `
      import { createPiExtension, resolvePiSessionSettings } from "@safety-core/pi/extension.ts";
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
        runtime: Promise.resolve({ config: { configDirectory: process.cwd() } }),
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
