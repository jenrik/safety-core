import { beforeAll, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

// The per-policy suites are colocated with their policies in `.safety-core/`, which
// `bun test` discovery skips because it is a dot directory. Importing them here is what
// makes them run under `bun test` and the pre-commit `bun run test` hook, so a new
// project-local `<policy>.test.ts` must be added to this list. Note that
// `safety-core test .safety-core/<policy>.test.ts` does not work: the runner looks for a
// sibling `<stem>.json`/`<stem>.mjs`, not the `<stem>.policy.json` naming used here.
import "../../../.safety-core/bun-run.test.ts";
import "../../../.safety-core/bun-test.test.ts";

import { discoverLocalDslPolicies, generateLocalPolicyConfig } from "../../../scripts/dev-harness.ts";
import { analyzeBashWithPolicies, completePolicyInitialEnvironment, initBundledBashParser } from "../src/index.ts";
import { type LoadedPolicySet, loadPolicySources } from "../src/policy/load.ts";
import { loadPolicyRuntime } from "../src/policy/runtime.ts";

const root = fileURLToPath(new URL("../../..", import.meta.url));
const manifest = JSON.parse(readFileSync(resolve(root, ".safety-core/config.json"), "utf8")) as {
  readonly version: number;
  readonly policies: readonly string[];
};

let loaded: LoadedPolicySet | undefined;

async function policySet(): Promise<LoadedPolicySet> {
  if (loaded === undefined) {
    loaded = await loadPolicySources(
      manifest.policies.map((reference) => ({ path: resolve(root, reference), scope: "project" as const })),
    );
  }
  return loaded;
}

function analyze(source: string) {
  return analyzeBashWithPolicies({
    source,
    policies: loaded!.policies,
    initialEnvironment: completePolicyInitialEnvironment({ PATH: "/usr/bin:/bin" }),
    cwd: root,
  });
}

beforeAll(async () => {
  await initBundledBashParser();
  await policySet();
});

test("project manifest selects exactly the two co-located bun policies", async () => {
  expect(manifest.version).toBe(1);
  expect(manifest.policies).toEqual([".safety-core/bun-run.policy.json", ".safety-core/bun-test.policy.json"]);
  for (const reference of manifest.policies) {
    expect(existsSync(resolve(root, reference)), reference).toBe(true);
  }
  const set = await policySet();
  expect(set.sources.map((source) => source.scope)).toEqual(["project", "project"]);
  expect(set.policies).toHaveLength(2);
});

test("the project dev loop is covered end to end", () => {
  for (const source of [
    "bun run build:native-packages",
    "bun run test",
    "bun run typescheck",
    "bun test",
    "bun test tests/example.test.ts",
    "bun run build:native-packages && bun test",
    "bun run build:native-packages && bun test tests/example.test.ts",
  ]) {
    expect(analyze(source).decision, source).toBe("allow");
  }
});

test("development harness scripts load only their workspace adapter", () => {
  const packageJson = JSON.parse(readFileSync(resolve(root, "package.json"), "utf8")) as {
    readonly scripts: Record<string, string>;
  };
  expect(packageJson.scripts["harness:opencode"]).toBe("bun scripts/dev-harness.ts opencode");
  expect(packageJson.scripts["harness:pi"]).toBe("bun scripts/dev-harness.ts pi");
  const openCodeConfig = JSON.parse(
    readFileSync(resolve(root, "packages/opencode/dev-config/opencode/opencode.json"), "utf8"),
  ) as { readonly plugins: readonly string[] };
  expect(openCodeConfig.plugins).toEqual(["../../dev-plugin"]);
  expect(readFileSync(resolve(root, "packages/opencode/dev-plugin/index.ts"), "utf8").trim()).toBe(
    'export { default } from "../extension.ts";',
  );
});

test("dev harness loads the local global and allowlisted project policy sets", async () => {
  const configHome = mkdtempSync(join(tmpdir(), "safety-core-config-test-"));
  try {
    await generateLocalPolicyConfig(root, configHome);
    const config = JSON.parse(readFileSync(resolve(configHome, "safety-core/config.json"), "utf8")) as {
      readonly policies: readonly string[];
      readonly projectPolicies: { readonly allowedRoots: readonly string[] };
    };
    const dslPolicies = discoverLocalDslPolicies(resolve(root, "policies/dsl"));

    expect(config.policies).toEqual([resolve(configHome, "safety-core/github-http.policy.mjs"), ...dslPolicies]);
    expect(config.policies.some((path) => path.endsWith("/github/github-http.policy.json"))).toBeFalse();
    expect(config.projectPolicies.allowedRoots).toEqual([root]);

    const runtime = await loadPolicyRuntime(root, { SAFETY_CORE_CONFIG_HOME: configHome });
    expect(runtime.policySet.sources[0]?.canonicalPath).toBe(resolve(configHome, "safety-core/github-http.policy.mjs"));
    expect(
      runtime.policySet.sources.filter((source) => source.scope === "project").map((source) => source.canonicalPath),
    ).toEqual(manifest.policies.map((path) => resolve(root, path)));
  } finally {
    rmSync(configHome, { recursive: true, force: true });
  }
});

test("property: local DSL discovery returns exactly policy JSON files at arbitrary depths", () => {
  const fixtures = mkdtempSync(join(tmpdir(), "safety-core-discovery-test-"));
  try {
    for (let seed = 0; seed < 32; seed++) {
      const directory = resolve(fixtures, String(seed));
      const expected: string[] = [];
      const fileCount = seed % 8;
      mkdirSync(directory, { recursive: true });
      for (let index = 0; index < fileCount; index++) {
        const nested = join(directory, `branch-${seed % 3}`, `level-${index % 4}`);
        const policy = join(nested, `policy-${seed}-${index}.policy.json`);
        mkdirSync(nested, { recursive: true });
        writeFileSync(policy, "{}");
        writeFileSync(join(nested, `other-${index}.policy.mjs`), "");
        writeFileSync(join(nested, `notes-${index}.md`), "");
        expected.push(policy);
      }
      expect(discoverLocalDslPolicies(directory)).toEqual(expected.sort());
    }
  } finally {
    rmSync(fixtures, { recursive: true, force: true });
  }
});

test("unreviewed scripts, escaping paths, excluded flags, and any `--` stay deferred", () => {
  for (const source of [
    "bun run lint",
    "bun run ./scripts/build-native-node-packages.ts",
    "bun run test tests/example.test.ts",
    "bun test /tmp/evil.test.ts",
    "bun test ../evil.test.ts",
    "bun test --preload=./setup.ts",
    "bun test --watch",
    "bun test -u",
    "bun test --",
    "bun test -- tests/example.test.ts",
    "bun test -- --timeout /tmp/evil.test.ts",
    "bun test -t -- --seed /tmp/evil.test.ts",
    "bun test --timeout -- tests/example.test.ts",
    "bun install",
    "bun typescheck",
  ]) {
    expect(analyze(source).decision, source).toBe("defer");
  }
});
