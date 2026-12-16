import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { after as afterAll, test } from "node:test";
import {
  nixPatchedGrammarSha256,
  patchedGrammarSha256,
  previousPatchedGrammarSha256,
} from "../../../scripts/build-bash-grammar.ts";
import { cleanupPackedPackages, packPackage as pack, repositoryRoot as root, run } from "./helpers/native-packages.ts";
import { expect } from "./helpers/test-expect.ts";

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

test("packed native packages exclude policy sources", { timeout: 30_000 }, () => {
  for (const packageName of packageDirectories) {
    const entries = run("tar", ["-tf", pack(packageName)], root)
      .trim()
      .split("\n");
    expect(entries).not.toContain("package/policies/");
    expect(entries.filter((entry) => PACKED_POLICY_SOURCE.test(entry))).toEqual([]);
  }
});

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

test("the Node core package root exports only its mockable runtime class", () => {
  const exports = JSON.parse(
    run(
      "node",
      [
        "--input-type=module",
        "--eval",
        `
    import * as core from "@safety-core/core";
    console.log(JSON.stringify(Object.keys(core)));
  `,
      ],
      root,
    ),
  );
  expect(exports).toEqual(["HarnessCore"]);
});

test("packed core includes the reproducibly generated patched Bash grammar", () => {
  const wasm = readTarballFile(pack("core"), "package/tree-sitter-bash.wasm");
  expect([patchedGrammarSha256, previousPatchedGrammarSha256, nixPatchedGrammarSha256]).toContain(
    createHash("sha256").update(wasm).digest("hex"),
  );
});
