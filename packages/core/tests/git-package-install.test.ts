import { afterAll, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

import {
  cleanupPackedPackages,
  installedPackage,
  publishPackageRepository,
  repositoryRoot,
  runAsync,
  startNativeServer,
  stubPackage,
  workspaceRegistryPackage,
  writePiHostStubs,
} from "./helpers/native-packages.ts";

afterAll(cleanupPackedPackages);

/**
 * A Git source install resolves the adapter's dependencies from the registry.
 * Every test therefore publishes the shared core package, its runtime
 * dependencies, and the Pi host modules (resolved but never installed) from a
 * local origin that also serves the package repositories over dumb HTTP.
 */
function registryPackages() {
  return {
    "@safety-core/core": workspaceRegistryPackage("core"),
    "@bufbuild/protobuf": installedPackage("@bufbuild/protobuf"),
    commander: installedPackage("commander"),
    "web-tree-sitter": installedPackage("web-tree-sitter"),
    "@earendil-works/pi-ai": stubPackage("@earendil-works/pi-ai", "1.10.0"),
    "@earendil-works/pi-coding-agent": stubPackage("@earendil-works/pi-coding-agent", "1.10.0"),
    "@earendil-works/pi-tui": stubPackage("@earendil-works/pi-tui", "1.10.0"),
    typebox: stubPackage("typebox", "1.3.27"),
  } as const;
}
function startFixture(options: { readonly packageName: string; readonly servedName: string }) {
  const work = mkdtempSync(join(tmpdir(), `safety-core-git-${options.packageName}-`));
  const gitRoot = join(work, "git");
  publishPackageRepository({
    packageName: options.packageName,
    gitRoot,
    servedName: options.servedName,
    workRoot: join(work, "repositories"),
  });
  const server = startNativeServer({ packages: registryPackages(), gitRoot });
  return {
    work,
    server,
    cleanup(): void {
      server.stop();
      rmSync(work, { recursive: true, force: true });
    },
  };
}

test("pi installs the Pi extension from a Git source", async () => {
  const fixture = startFixture({ packageName: "pi", servedName: "safety-core-pi" });
  try {
    const agent = join(fixture.work, "agent");
    mkdirSync(agent, { recursive: true });
    const source = `git:${fixture.server.gitUrl("safety-core-pi")}`;
    await runAsync(join(repositoryRoot, "node_modules", ".bin", "pi"), ["install", source], fixture.work, {
      env: {
        ...process.env,
        HOME: fixture.work,
        PI_CODING_AGENT_DIR: agent,
        PI_OFFLINE: "1",
        npm_config_registry: fixture.server.url,
      },
    });

    expect(JSON.parse(readFileSync(join(agent, "settings.json"), "utf8")).packages).toEqual([source]);
    const checkout = join(agent, "git", "127.0.0.1", "git", "safety-core-pi");
    const manifest = JSON.parse(readFileSync(join(checkout, "package.json"), "utf8"));
    expect(manifest.pi).toEqual({ extensions: ["./extension.ts"] });
    expect(existsSync(join(checkout, "extension.ts"))).toBe(true);

    writePiHostStubs(checkout);
    const entry = pathToFileURL(join(checkout, "extension.ts")).href;
    const imported = await runAsync(
      "bun",
      [
        "--eval",
        `const module = await import(${JSON.stringify(entry)});
         if (typeof module.createPiExtension !== "function") throw new Error("Pi extension entrypoint did not load");`,
      ],
      checkout,
    );
    expect(imported).toBe("");
  } finally {
    fixture.cleanup();
  }
}, 120_000);

test("opencode installs the plugin from a Git source", async () => {
  const fixture = startFixture({ packageName: "opencode", servedName: "safety-core-opencode" });
  try {
    const installation = join(fixture.work, "installation");
    mkdirSync(installation, { recursive: true });
    await runAsync("npm", ["init", "--yes"], installation);
    await runAsync(
      "npm",
      ["install", "--no-audit", "--no-fund", `git+${fixture.server.gitUrl("safety-core-opencode")}`],
      installation,
      { env: { ...process.env, npm_config_registry: fixture.server.url } },
    );

    const installed = join(installation, "node_modules", "@safety-core", "opencode");
    const manifest = JSON.parse(readFileSync(join(installed, "package.json"), "utf8"));
    expect(manifest.private).toBeUndefined();
    expect(manifest.files).toEqual(["index.ts", "src"]);
    expect(existsSync(join(installed, "index.ts"))).toBe(true);
    expect(existsSync(join(installed, "src", "file-permissions.ts"))).toBe(true);
    expect(existsSync(join(installed, "tests"))).toBe(false);

    // OpenCode's V2 loader accepts a default export shaped like `{ id, setup }`.
    const imported = await runAsync(
      "bun",
      [
        "--eval",
        `const module = await import("@safety-core/opencode");
         const plugin = module.default;
         if (plugin?.id !== "safety-core" || typeof plugin.setup !== "function") throw new Error("invalid plugin module");`,
      ],
      installation,
    );
    expect(imported).toBe("");
  } finally {
    fixture.cleanup();
  }
}, 120_000);
