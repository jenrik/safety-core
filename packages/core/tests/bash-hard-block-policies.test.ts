import { before as beforeAll, describe, test } from "node:test";
import { expect } from "./helpers/test-expect.ts";
import { readFileSync } from "node:fs";
import { createBashTestHarness } from "./bash-analysis-helpers.ts";
import { compilePolicyDocument } from "../src/policy/dsl/compile.ts";
import { createDslPolicy } from "../src/policy/dsl/evaluate.ts";
import { parsePolicyDocument } from "../src/policy/dsl/validate.ts";
import type { ValidatedBashPolicy } from "../src/policy/types.ts";

const bashTest = createBashTestHarness();
const { analyzeBashWithPolicies } = bashTest;

const policies = ["secret-read", "unsupported-shell-source", "kubernetes/kubectl"].map((name) => {
  const path = new URL(`../../../policies/dsl/${name}.policy.json`, import.meta.url);
  return createDslPolicy(compilePolicyDocument(parsePolicyDocument(readFileSync(path, "utf8"))), path.pathname);
});

beforeAll(() => bashTest.initialize(import.meta.url));

function decision(source: string, activePolicies: readonly ValidatedBashPolicy[] = policies): string {
  return analyzeBashWithPolicies({
    source,
    initialEnvironment: { kind: "verified", values: {} },
    policies: activePolicies,
  }).decision;
}

describe("loaded Bash DSL guard policies", () => {
  test("blocks secret operands through structural wrapper and nested-shell routes", () => {
    for (const source of [
      "cat credentials.json",
      "env -i cat credentials.json",
      "command cat credentials.json",
      "bash -c 'cat credentials.json'",
    ]) {
      expect(decision(source), source).toBe("deny");
    }
  });

  test("property: reader aliases and protected filenames are denied in direct and wrapped routes", () => {
    const readers = ["cat", "head", "tail", "less", "bat", "more", "view", "xxd", "od", "hexdump", "strings"];
    const secrets = ["credentials.json", "service-account-prod.json", "private.pem", "app.env"];
    const wrappers = ["", "command ", "env -i ", "strace -f "];

    for (const reader of readers) {
      for (const secret of secrets) {
        for (const wrapper of wrappers) {
          const source = `${wrapper}${reader} ${secret}`;
          expect(decision(source), source).toBe("deny");
        }
      }
    }
  });

  test("keeps safe examples and ordinary files out of the secret guard", () => {
    expect(decision("cat README.md")).toBe("defer");
    expect(decision("cat .env.example")).toBe("defer");
    expect(decision("cat credentials.json.example")).toBe("defer");
  });

  test("blocks unsupported shell-source routes and the reviewed kubectl secret command", () => {
    expect(decision("fish -c 'echo unsafe'")).toBe("deny");
    expect(decision("env -i kubectl view-secret app")).toBe("deny");
  });
});
