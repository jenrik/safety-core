import { spawnSync } from "node:child_process";
import { rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

/** Repository root, shared by the native package tests. */
export const repositoryRoot = resolve(dirname(fileURLToPath(import.meta.url)), "../../../..");

const packedTarballs = new Map<string, string>();

/** Run a command and return its standard output, failing on a non-zero exit. */
export function run(command: string, args: readonly string[], cwd: string): string {
  const result = spawnSync(command, args, { cwd, encoding: "utf8" });
  if (result.status !== 0) {
    throw new Error(`${command} ${args.join(" ")} failed:\n${result.stderr || result.stdout}`);
  }
  return result.stdout;
}

/**
 * Pack a workspace package once per test run. Tarballs land beside the package
 * so `npm pack` resolves the repository's lockfile and build tooling.
 */
export function packPackage(packageName: string): string {
  const existing = packedTarballs.get(packageName);
  if (existing) {
    return existing;
  }
  const directory = join(repositoryRoot, "packages", packageName);
  const output = run("npm", ["pack", "--json"], directory);
  const filename = JSON.parse(output)[0]?.filename;
  if (typeof filename !== "string") {
    throw new Error(`npm pack did not produce ${packageName}`);
  }
  const tarball = join(directory, filename);
  packedTarballs.set(packageName, tarball);
  return tarball;
}

/** Remove every tarball this module created; register it from `afterAll`. */
export function cleanupPackedPackages(): void {
  for (const tarball of packedTarballs.values()) {
    rmSync(tarball, { force: true });
  }
  packedTarballs.clear();
}
