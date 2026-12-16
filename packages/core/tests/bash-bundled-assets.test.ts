import { rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { after as afterAll, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { BashParserFailure, BundledBashParser, resolveBundledBashAssets } from "../src/shell.ts";
import { expect } from "./helpers/test-expect.ts";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const fixtures: string[] = [];

afterAll(() => {
  for (const fixture of fixtures) {
    rmSync(fixture, { force: true, recursive: true });
  }
});

test("resolves generated source, packed core, and source Pi adapter grammars independently of the runtime", () => {
  const runtimePath = join(root, "node_modules", "web-tree-sitter", "web-tree-sitter.wasm");
  const grammarPath = join(root, "packages", "core", "tree-sitter-bash.wasm");
  for (const modulePath of [
    join(root, "packages", "core", "src", "shell.ts"),
    join(root, "packages", "core", "dist", "index.js"),
    join(root, "packages", "pi", "extension.ts"),
  ]) {
    expect(resolveBundledBashAssets(pathToFileURL(modulePath).href, runtimePath), modulePath).toEqual({
      grammarPath,
      runtimePath,
    });
  }
});

test("wraps missing grammar assets in a fail-closed parser failure", async () => {
  const runtimePath = join(root, "node_modules", "web-tree-sitter", "web-tree-sitter.wasm");
  let failure: unknown;
  try {
    await BundledBashParser.create({
      grammarPath: join(tmpdir(), "safety-core-missing-tree-sitter-bash.wasm"),
      runtimePath,
    });
  } catch (error) {
    failure = error;
  }

  expect(failure).toBeInstanceOf(BashParserFailure);
  expect(failure).toMatchObject({
    code: "SAFETY_CORE_BASH_PARSER_FAILURE",
    cause: expect.anything(),
  });
});
