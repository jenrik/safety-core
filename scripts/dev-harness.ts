import { spawn, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { constants as osConstants, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");

export function discoverLocalDslPolicies(directory: string): string[] {
  return readdirSync(directory, { withFileTypes: true })
    .flatMap((entry) => {
      const path = join(directory, entry.name);
      return entry.isDirectory()
        ? discoverLocalDslPolicies(path)
        : entry.isFile() && entry.name.endsWith(".policy.json")
          ? [path]
          : [];
    })
    .sort();
}

export async function generateLocalPolicyConfig(repositoryRoot: string, configHome: string): Promise<void> {
  const safetyCoreDirectory = join(configHome, "safety-core");
  mkdirSync(safetyCoreDirectory, { recursive: true });

  const githubPolicy = join(safetyCoreDirectory, "github-http.policy.mjs");
  const build = spawnSync(
    process.execPath,
    [
      "build",
      "--target=node",
      "--format=esm",
      `--outfile=${githubPolicy}`,
      resolve(repositoryRoot, "policies/code/github-http.policy.ts"),
    ],
    { cwd: repositoryRoot, encoding: "utf8" },
  );
  if (build.error) {
    throw build.error;
  }
  if (build.status !== 0) {
    throw new Error(build.stderr || build.stdout || "failed to bundle the local GitHub HTTP policy");
  }

  writeFileSync(
    join(safetyCoreDirectory, "config.json"),
    `${JSON.stringify(
      {
        version: 1,
        policies: [githubPolicy, ...discoverLocalDslPolicies(resolve(repositoryRoot, "policies/dsl"))],
        projectPolicies: { mode: "allowlisted", allowedRoots: [repositoryRoot] },
        bashAnalysis: {
          maxFunctionDepth: 128,
          maxNestedScriptDepth: 64,
          maxSteps: 7500,
          maxWorkItems: 10000,
        },
      },
      null,
      2,
    )}\n`,
  );
}

async function runHarness(adapter: "opencode" | "pi"): Promise<void> {
  const configHome = mkdtempSync(join(tmpdir(), "safety-core-dev-harness-"));
  try {
    await generateLocalPolicyConfig(root, configHome);
    const env = {
      ...process.env,
      SAFETY_CORE_CONFIG_HOME: configHome,
      ...(adapter === "opencode"
        ? { OPENCODE_CONFIG_DIR: resolve(root, "packages/opencode/dev-config/opencode") }
        : {}),
    };
    const command =
      adapter === "opencode"
        ? ["opencode", "--standalone"]
        : ["pi", "--no-extensions", "--extension", "./packages/pi/extensions/extension.js"];
    const child = spawn(command[0]!, command.slice(1), { cwd: root, env, stdio: "inherit" });
    const forwardSignal = (signal: NodeJS.Signals) => child.kill(signal);
    process.on("SIGINT", forwardSignal);
    process.on("SIGTERM", forwardSignal);
    try {
      const exitCode = await new Promise<number>((resolveExit, reject) => {
        child.once("error", reject);
        child.once("exit", (code, signal) =>
          resolveExit(code ?? (signal === null ? 1 : 128 + (osConstants.signals[signal] ?? 1))),
        );
      });
      process.exitCode = exitCode;
    } finally {
      process.off("SIGINT", forwardSignal);
      process.off("SIGTERM", forwardSignal);
    }
  } finally {
    rmSync(configHome, { recursive: true, force: true });
  }
}

if (import.meta.main) {
  const adapter = process.argv[2];
  if (adapter !== "opencode" && adapter !== "pi") {
    throw new Error("usage: bun scripts/dev-harness.ts <opencode|pi>");
  }
  await runHarness(adapter);
}
