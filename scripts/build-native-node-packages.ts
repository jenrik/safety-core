import { mkdirSync, rmSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { buildPatchedBashGrammar } from "./build-bash-grammar.ts";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");

async function build(
  entrypoint: string,
  outdir: string,
  external: readonly string[] = [],
  banner?: string,
): Promise<void> {
  const result = await Bun.build({
    entrypoints: [resolve(root, entrypoint)],
    outdir: resolve(root, outdir),
    naming: "[name].js",
    target: "node",
    format: "esm",
    external: [...external],
    ...(banner === undefined ? {} : { banner }),
  });
  if (!result.success) {
    throw new Error(result.logs.map((log) => log.message).join("\n"));
  }
}

for (const packageName of ["core", "pi", "claude-code"]) {
  rmSync(resolve(root, "packages", packageName, "dist"), { force: true, recursive: true });
  mkdirSync(resolve(root, "packages", packageName, "dist"), { recursive: true });
}

await build("packages/core/src/index.ts", "packages/core/dist", ["web-tree-sitter"]);
await build("packages/core/src/cli.ts", "packages/core/dist", ["web-tree-sitter"], "#!/usr/bin/env node\n");
await build("packages/core/src/policy/testing.ts", "packages/core/dist", ["web-tree-sitter", "bun:test"]);
await build("packages/core/src/test-preload.ts", "packages/core/dist", ["web-tree-sitter", "bun:test"]);
await buildPatchedBashGrammar(root, resolve(root, "packages/core/tree-sitter-bash.wasm"));

await build("packages/pi/extension.ts", "packages/pi/extensions", [
  "@safety-core/core",
  "@earendil-works/pi-coding-agent",
  "@earendil-works/pi-ai",
  "@earendil-works/pi-tui",
  "typebox",
]);

for (const hook of [
  "bash_policy",
  "github_raw_redirect",
  "kubectl_secret_audit_log",
  "secret_command_reminder",
  "secrets_policy",
]) {
  await build(
    `packages/claude-code/${hook}.ts`,
    "packages/claude-code/dist",
    ["@safety-core/core"],
    "#!/usr/bin/env node\n",
  );
}
