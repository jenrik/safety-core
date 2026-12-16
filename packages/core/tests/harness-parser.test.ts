import { test } from "node:test";
import { expect } from "./helpers/test-expect.ts";

import { BashParserFailure, type BashParser } from "../src/shell.ts";
import { HarnessCore } from "../src/harness.ts";
import type { LoadedPolicyRuntime } from "../src/policy/runtime.ts";

const runtime = {
  limits: { maxFunctionDepth: 8, maxNestedScriptDepth: 8, maxSteps: 100, maxWorkItems: 100 },
  policySet: { policies: [] },
} as unknown as LoadedPolicyRuntime;

function recordingParser(sources: string[]): BashParser {
  return {
    parse(source) {
      sources.push(source);
      return { kind: "program", source, statements: [] };
    },
  };
}

test("caches concurrent initialization per core and keeps the first module URL", async () => {
  const parsedSources: string[] = [];
  const requestedUrls: Array<string | undefined> = [];
  const core = new HarnessCore(async (moduleUrl) => {
    requestedUrls.push(moduleUrl);
    return recordingParser(parsedSources);
  });

  expect(Object.isFrozen(core)).toBe(true);
  const first = core.initializeBashParser("file:///first/adapter.js");
  const concurrent = core.initializeBashParser("file:///second/adapter.js");
  expect(concurrent).toBe(first);
  await Promise.all([first, concurrent]);

  core.evaluateLoadedPolicies(runtime, "echo ready");
  expect(requestedUrls).toEqual(["file:///first/adapter.js"]);
  expect(parsedSources).toEqual(["echo ready"]);
});

test("fails closed before readiness and shares the pending initialization", async () => {
  const parsedSources: string[] = [];
  let resolveParser!: (parser: BashParser) => void;
  const core = new HarnessCore(() => new Promise((resolve) => (resolveParser = resolve)));
  const pending = core.initializeBashParser();

  expect(core.initializeBashParser("file:///ignored.js")).toBe(pending);
  expect(() => core.evaluateLoadedPolicies(runtime, "echo too early")).toThrow(BashParserFailure);

  await Promise.resolve();
  resolveParser(recordingParser(parsedSources));
  await pending;
  core.evaluateLoadedPolicies(runtime, "echo ready");
  expect(parsedSources).toEqual(["echo ready"]);
});

test("keeps initialization failures failed and propagates the parser failure to evaluation", async () => {
  const cause = new Error("asset unavailable");
  let factoryCalls = 0;
  const core = new HarnessCore(async () => {
    factoryCalls++;
    throw cause;
  });
  const initialization = core.initializeBashParser();
  const failure = await initialization.catch((error: unknown) => error);

  expect(failure).toBeInstanceOf(BashParserFailure);
  expect(failure).toMatchObject({ code: "SAFETY_CORE_BASH_PARSER_FAILURE", cause });
  expect(core.initializeBashParser("file:///retry.js")).toBe(initialization);
  await expect(core.initializeBashParser()).rejects.toBe(failure);
  expect(() => core.evaluateLoadedPolicies(runtime, "echo after failure")).toThrow(failure);
  expect(factoryCalls).toBe(1);
});

test("separate cores retain and use their own parser instances", async () => {
  const firstSources: string[] = [];
  const secondSources: string[] = [];
  const first = new HarnessCore(async () => recordingParser(firstSources));
  const second = new HarnessCore(async () => recordingParser(secondSources));

  await Promise.all([first.initializeBashParser(), second.initializeBashParser()]);
  first.evaluateLoadedPolicies(runtime, "first command");
  second.evaluateLoadedPolicies(runtime, "second command");

  expect(firstSources).toEqual(["first command"]);
  expect(secondSources).toEqual(["second command"]);
});
