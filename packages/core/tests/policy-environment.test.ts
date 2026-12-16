import { describe, test } from "node:test";
import { expect } from "./helpers/test-expect.ts";
import {
  BASH_FUNCTIONS_CAPTURED_FACT,
  completePolicyInitialEnvironment,
  policyInitialEnvironment,
} from "../src/bash/policy-environment.ts";

describe("policy environment filtering", () => {
  test("captures reviewed Git facts and excludes credentials", () => {
    expect(
      policyInitialEnvironment({
        GIT_EXTERNAL_DIFF: "/tmp/diff-helper",
        GIT_CONFIG_COUNT: "1",
        GIT_CONFIG_KEY_0: "diff.external",
        GIT_CONFIG_VALUE_0: "Authorization: credential-canary",
        GH_PAGER: "/tmp/gh-pager",
        PAGER: "/tmp/shared-pager",
        GH_TOKEN: "never-capture",
        GITHUB_TOKEN: "never-capture",
        HOME: "/home/agent",
        SECRET_TOKEN: "not-exposed",
      }),
    ).toMatchObject({
      kind: "filtered",
      values: {
        GIT_EXTERNAL_DIFF: "/tmp/diff-helper",
        GIT_CONFIG_COUNT: "1",
        GIT_CONFIG_KEY_0: "diff.external",
        GH_PAGER: "/tmp/gh-pager",
        PAGER: "/tmp/shared-pager",
      },
    });
  });

  test("property: captures indexed Git config keys but never their values", () => {
    for (let index = 0; index < 64; index++) {
      const key = `GIT_CONFIG_KEY_${index}`;
      const value = `GIT_CONFIG_VALUE_${index}`;
      const environment = policyInitialEnvironment({
        [key]: "http.extraHeader",
        [value]: `credential-canary-${index}`,
      });
      expect(environment).toMatchObject({ kind: "filtered", values: { [key]: "http.extraHeader" } });
    }
  });

  test("redacts inherited GIT_CONFIG_PARAMETERS while retaining its unsafe presence", () => {
    const canary = "http.extraHeader=Authorization:credential-canary";
    const environment = policyInitialEnvironment({ GIT_CONFIG_PARAMETERS: canary });
    expect(environment.kind).toBe("filtered");
    if (environment.kind !== "filtered") {
      throw new Error("expected filtered environment");
    }
    expect(environment.values.GIT_CONFIG_PARAMETERS).not.toBe(canary);
    expect(environment.values.GIT_CONFIG_PARAMETERS).not.toBe("");
  });

  test("property: inherited Git config parameter values reduce to one presence fact", () => {
    const captured = new Set<string>();
    for (let index = 0; index < 64; index++) {
      const canary = `http.extraHeader=credential-canary-${index}`;
      const environment = policyInitialEnvironment({ GIT_CONFIG_PARAMETERS: canary });
      if (environment.kind !== "filtered") {
        throw new Error("expected filtered environment");
      }
      expect(environment.values.GIT_CONFIG_PARAMETERS).not.toContain(canary);
      captured.add(environment.values.GIT_CONFIG_PARAMETERS!);
    }
    expect(captured.size).toBe(1);
  });

  test("defines present, empty, unset, and unavailable behavior without emitting values", () => {
    expect(policyInitialEnvironment({ PAGER: "" })).toMatchObject({ kind: "filtered", values: { PAGER: "" } });
    const pager = policyInitialEnvironment({ PAGER: "less" });
    expect(pager.kind === "filtered" ? Object.keys(pager.values) : []).toEqual([BASH_FUNCTIONS_CAPTURED_FACT, "PAGER"]);
    const empty = policyInitialEnvironment({});
    expect(empty).toMatchObject({
      kind: "filtered",
      values: { [BASH_FUNCTIONS_CAPTURED_FACT]: "__SAFETY_CORE_PRESENT" },
    });
    expect(empty.kind === "filtered" ? empty.unset : []).toContain("PAGER");
  });

  test("property: complete adapter snapshots preserve inherited values and prove other names absent", () => {
    for (let index = 0; index < 256; index++) {
      const canary = `inherited-value-${index}-!$%`;
      expect(completePolicyInitialEnvironment({ CANARY_INHERITED: canary, EMPTY: "" }), `seed ${index}`).toEqual({
        kind: "verified",
        values: { CANARY_INHERITED: canary, EMPTY: "", [BASH_FUNCTIONS_CAPTURED_FACT]: "__SAFETY_CORE_PRESENT" },
      });
    }
  });

  test("property: filtered and complete snapshots derive exported Bash function lookup facts", () => {
    for (let index = 0; index < 128; index++) {
      const name = `tool_${index}`;
      const key = `BASH_FUNC_${name}%%`;
      const body = `() { printf '%s' 'value-${index}'; }`;
      for (const snapshot of [
        policyInitialEnvironment({ [key]: body }),
        completePolicyInitialEnvironment({ [key]: body }),
      ]) {
        if (snapshot.kind === "unavailable") {
          throw new Error("expected captured function environment");
        }
        expect(snapshot.values[key], key).toBe(body);
        expect(snapshot.values[`__SAFETY_CORE_BASH_FUNCTION_${name}`], key).toBe("__SAFETY_CORE_PRESENT");
      }
    }
  });
});
