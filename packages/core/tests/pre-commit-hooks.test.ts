import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const manifestPath = resolve(import.meta.dir, "../../../.pre-commit-hooks.yaml");
const manifest = readFileSync(manifestPath, "utf8");
const config = readFileSync(resolve(import.meta.dir, "../../../.pre-commit-config.yaml"), "utf8");
const flake = readFileSync(resolve(import.meta.dir, "../../../flake.nix"), "utf8");
const packageJson = JSON.parse(readFileSync(resolve(import.meta.dir, "../../../package.json"), "utf8"));

function hookBlock(id: string): string {
  const block = manifest.split(/(?=^- id: )/m).find((candidate) => candidate.startsWith(`- id: ${id}\n`));
  if (block === undefined) {
    throw new Error(`missing pre-commit hook: ${id}`);
  }
  return block;
}

function configuredHookBlock(id: string): string {
  const block = config.split(/(?=      - id: )/m).find((candidate) => candidate.startsWith(`      - id: ${id}\n`));
  if (block === undefined) {
    throw new Error(`missing configured pre-commit hook: ${id}`);
  }
  return block;
}

describe("published pre-commit hooks", () => {
  test("defines a filename-independent project-policy validation hook", () => {
    const hook = hookBlock("safety-core-validate-project-policies");

    expect(hook).toContain("entry: safety-core validate");
    expect(hook).toContain("language: node");
    expect(hook).toContain("pass_filenames: false");
    expect(hook).toContain("always_run: true");
  });

  test("defines a serial declarative-policy collection lint hook", () => {
    const hook = hookBlock("safety-core-lint-policy-collection");

    expect(hook).toContain("policy validate");
    expect(hook).toContain("language: node");
    expect(hook).toContain("require_serial: true");
  });

  test("installs the collection lint hook in this repository's pre-commit configuration", () => {
    expect(config).toContain("- id: safety-core-lint-policy-collection");
    expect(config).toContain("entry: >-");
    expect(config).toContain("bun packages/core/src/cli.ts policy validate");
    expect(config).toContain("language: system");
  });

  test("property: the collection hook selects only declarative policy filenames", () => {
    const hook = hookBlock("safety-core-lint-policy-collection");
    const files = hook.match(/^  files: (.+)$/m)?.[1];
    expect(files).toBeDefined();
    const policyFiles = new RegExp(files!);

    for (let seed = 0; seed < 1_024; seed++) {
      const stem = `policy-${seed.toString(36)}`;
      expect(policyFiles.test(`${stem}.policy.json`), `seed ${seed}`).toBe(true);
      expect(policyFiles.test(`${stem}.json`), `seed ${seed}`).toBe(false);
      expect(policyFiles.test(`${stem}.policy.mjs`), `seed ${seed}`).toBe(false);
      expect(policyFiles.test(`${stem}.policy.json.bak`), `seed ${seed}`).toBe(false);
    }
  });
});

describe("repository Biome hooks", () => {
  test("runs the pinned Biome package through Bun in the Nix development shell", () => {
    const packages = flake.match(/defaultDevShell = pkgs\.mkShell \{\s*packages = \[([\s\S]*?)\];/)?.[1];
    expect(packages).toContain("pkgs.bun");
    const biomeCommand = `bunx @biomejs/biome@${packageJson.devDependencies["@biomejs/biome"]}`;

    for (const [id, command] of [
      ["biome-format", `${biomeCommand} format --write`],
      ["biome-lint", `${biomeCommand} lint`],
    ] as const) {
      const hook = configuredHookBlock(id);
      expect(hook).toContain(`entry: ${command}`);
      expect(hook).toContain("language: system");
    }
  });

  test("property: both Biome hooks select JavaScript and TypeScript files only", () => {
    for (const id of ["biome-format", "biome-lint"]) {
      const files = configuredHookBlock(id).match(/^        files: (.+)$/m)?.[1];
      expect(files).toBeDefined();
      const pattern = new RegExp(files!);

      for (let seed = 0; seed < 64; seed++) {
        const stem = `source-${seed.toString(36)}`;
        for (const extension of ["ts", "tsx", "js", "jsx", "mjs", "cjs"]) {
          expect(pattern.test(`nested/${stem}.${extension}`), `seed ${seed}: ${extension}`).toBe(true);
        }
        for (const extension of ["json", "nix", "md", "py", "ts.map"]) {
          expect(pattern.test(`nested/${stem}.${extension}`), `seed ${seed}: ${extension}`).toBe(false);
        }
      }
    }
  });
});
