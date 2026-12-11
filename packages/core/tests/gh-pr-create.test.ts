import { beforeAll, describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { analyzeBashWithPolicies } from "../src/authorization.ts";
import { completePolicyInitialEnvironment } from "../src/bash/policy-environment.ts";
import { compilePolicyDocument } from "../src/policy/dsl/compile.ts";
import { createDslPolicy } from "../src/policy/dsl/evaluate.ts";
import { parsePolicyDocument } from "../src/policy/dsl/validate.ts";
import { initBundledBashParser } from "../src/shell.ts";

const repositories = ["github.com/acme/widgets", "github.example.com/platform/service"];
const organizations = ["trusted-org"];

function readPolicy(path: URL) {
  return createDslPolicy(compilePolicyDocument(parsePolicyDocument(readFileSync(path, "utf8"))), path.pathname);
}

function renderPrPolicy(allowedRepositories = repositories, allowedOrganizations = organizations) {
  return execFileSync(
    "node",
    ["scripts/render-gh-pr-create-dsl.mjs", JSON.stringify({ allowedRepositories, allowedOrganizations })],
    { cwd: process.cwd(), encoding: "utf8" },
  );
}

const prPolicy = createDslPolicy(
  compilePolicyDocument(parsePolicyDocument(renderPrPolicy())),
  "/generated/gh-pr-create.policy.json",
);
const policies = [
  readPolicy(new URL("../../../policies/dsl/github/gh-api.policy.json", import.meta.url)),
  readPolicy(new URL("../../../policies/dsl/github/gh-read-only.policy.json", import.meta.url)),
  prPolicy,
];

function decision(source: string, activePolicies = policies): string {
  return analyzeBashWithPolicies({
    source,
    initialEnvironment: completePolicyInitialEnvironment({ GH_PROMPT_DISABLED: "1" }),
    policies: activePolicies,
  }).decision;
}

beforeAll(async () => {
  await initBundledBashParser();
});

describe("generated gh pr create DSL policy", () => {
  test("allows allowlisted targets with an accepted title/body form", () => {
    expect(decision("gh pr create --repo github.com/acme/widgets --title fix --body details")).toBe("allow");
    expect(decision("gh pr create --repo github.example.com/platform/service --fill")).toBe("allow");
    expect(decision("gh pr create --repo github.com/trusted-org/any-repo --fill")).toBe("allow");
    expect(decision("gh pr new --repo github.com/acme/widgets --fill")).toBe("allow");
  });

  test("denies missing, malformed, and unallowlisted explicit targets", () => {
    for (const command of [
      "gh pr create --fill",
      "gh pr create --repo",
      "gh pr create --repo attacker/widgets --fill",
      "gh pr create --repo github.example.com/acme/widgets --fill",
      "gh pr create --repo github.com/acme/widgets",
    ]) {
      expect(decision(command), command).toBe("deny");
    }
  });

  test("denies interactive, local-input, and malformed creation forms", () => {
    for (const command of [
      "gh pr create --repo github.com/acme/widgets --body-file README.md --title test",
      "gh pr create --repo github.com/acme/widgets --template pull_request.md --title test",
      "gh pr create --repo github.com/acme/widgets --recover recovery.txt",
      "gh pr create --repo github.com/acme/widgets --attach screenshot.png --fill",
      "gh pr create --repo github.com/acme/widgets --dry-run --fill",
      "gh pr create --repo github.com/acme/widgets --unknown --fill",
      "gh pr create --repo github.com/acme/widgets --title fix",
      "gh pr create --repo github.com/acme/widgets --fill extra",
      "gh pr create --repo github.com/acme/widgets --fill > result.txt",
    ]) {
      expect(decision(command), command).toBe("deny");
    }
  });

  test("does not grant permission to adjacent gh API or non-create routes", () => {
    expect(decision("gh api user -X POST")).toBe("deny");
    expect(decision("gh api user")).toBe("defer");
    expect(decision("gh pr list --repo attacker/widgets")).toBe("defer");
  });

  test("property: generated repository allowlists do not admit a different target", () => {
    let state = 0x8badf00d;
    const random = (): number => {
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
      return state;
    };

    for (let index = 0; index < 64; index++) {
      const owner = `owner${random() % 100000}`;
      const repository = `repo${random() % 100000}`;
      const allowed = random() % 2 === 0;
      const target = allowed
        ? `github.com/${owner}/${repository}`
        : `github.com/${owner}${(random() % 9) + 1}/${repository}`;
      const flag = ["--repo", "-R", "--repo=", "-R="][random() % 4]!;
      const value = flag.endsWith("=") ? `${flag}${target}` : `${flag} ${target}`;
      const activePolicy = createDslPolicy(
        compilePolicyDocument(parsePolicyDocument(renderPrPolicy([`github.com/${owner}/${repository}`], []))),
        "/generated/property-gh-pr-create.policy.json",
      );

      expect(decision(`gh pr create --fill ${value}`, [activePolicy]), target).toBe(allowed ? "allow" : "deny");
    }
  });
});
