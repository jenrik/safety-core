import { spawn } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const e2e = resolve(root, "packages/opencode/tests/e2e");

async function run(command: string[], cwd: string, env: Record<string, string | undefined> = {}): Promise<string> {
  const child = spawn(command[0]!, command.slice(1), {
    cwd,
    env: { ...process.env, ...env },
    stdio: ["ignore", "pipe", "inherit"],
  });
  let output = "";
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk: string) => (output += chunk));
  const status = await new Promise<number | null>((resolveStatus, reject) => {
    child.once("error", reject);
    child.once("close", (code) => resolveStatus(code));
  });
  if (status !== 0) {
    throw new Error(`${command.join(" ")} failed with status ${status}`);
  }
  return output;
}

const plugin = (await run(["nix", "build", ".#opencodeV2Plugin", "--no-link", "--print-out-paths"], root)).trim();
if (!plugin.startsWith("/nix/store/")) {
  throw new Error("Nix did not produce an OpenCode V2 plugin path");
}

await run(["bun", "install", "--frozen-lockfile"], e2e);

const drive = resolve(e2e, "node_modules/.bin/opencode-drive");
const environment = {
  SAFETY_CORE_E2E_ROOT: root,
  SAFETY_CORE_OPENCODE_V2_PLUGIN: plugin,
};
for (const scenario of ["secret-read", "permission-prompt", "policy-reload"]) {
  await run([drive, "run", `./${scenario}.ts`], e2e, environment);
}
