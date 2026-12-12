import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

export const patchedGrammarSha256 = "c90984199054cafd0fc81d0d8a7b0681c24c1e3d176d8155ed0ce44d887199a1";
export const previousPatchedGrammarSha256 = "eb50cd2e99de45c9ab2da59cc8ad4d3bad4449db19bcd1e25c94eccf4275d80a";
export const nixPatchedGrammarSha256 = "3525253b7c78703d74e51429d9ff612e9d46240da9b6ce9fb61e4ca06a48f6a2";

async function run(command: readonly string[], cwd: string): Promise<void> {
  const process = Bun.spawn([...command], { cwd, stderr: "inherit", stdout: "inherit" });
  if ((await process.exited) !== 0) {
    throw new Error(`${command.join(" ")} failed`);
  }
}

export async function buildPatchedBashGrammar(root: string, outputPath: string): Promise<void> {
  if (
    existsSync(outputPath) &&
    [patchedGrammarSha256, previousPatchedGrammarSha256, nixPatchedGrammarSha256].includes(
      createHash("sha256").update(readFileSync(outputPath)).digest("hex"),
    )
  ) {
    return;
  }
  rmSync(outputPath, { force: true });
  const grammarPackage = resolve(root, "packages", "core", "vendor", "tree-sitter-bash");
  const patches = [
    "tree-sitter-bash-bracket-function.patch",
    "tree-sitter-bash-heredoc.patch",
    "tree-sitter-bash-time-coproc.patch",
  ];
  const workDir = mkdtempSync(join(tmpdir(), "safety-core-tree-sitter-bash-"));
  const grammarDir = join(workDir, "tree-sitter-bash");
  try {
    cpSync(grammarPackage, grammarDir, { recursive: true });
    for (const patch of patches) {
      await run(["patch", "--batch", "--fuzz=0", "-p1", "-i", resolve(root, "patches", patch)], grammarDir);
    }
    const cli = resolve(root, "node_modules", ".bin", process.platform === "win32" ? "tree-sitter.cmd" : "tree-sitter");
    await run([cli, "generate"], grammarDir);
    await run([cli, "build", "--wasm", "--output", outputPath], grammarDir);
    const digest = createHash("sha256").update(readFileSync(outputPath)).digest("hex");
    if (![patchedGrammarSha256, previousPatchedGrammarSha256].includes(digest)) {
      throw new Error(`generated tree-sitter-bash.wasm digest ${digest} does not match a verified native digest`);
    }
  } finally {
    rmSync(workDir, { force: true, recursive: true });
  }
}
