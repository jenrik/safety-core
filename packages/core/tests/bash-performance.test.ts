import { copyFileSync, mkdirSync, mkdtempSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after as afterAll, before as beforeAll, test } from "node:test";
import { dispatchCommand, preflightCommand } from "../src/bash/dispatch.ts";
import { type Environment, fromInitialEnvironment, fromVerifiedInitialEnvironment } from "../src/bash/environment.ts";
import { safe } from "../src/bash/outcome.ts";
import { DEFAULT_BASH_ANALYSIS_LIMITS, type DispatchTarget, runSteps } from "../src/bash/runner.ts";
import { walkProgram } from "../src/bash/walker.ts";
import { createBashTestHarness } from "./bash-analysis-helpers.ts";
import { expect } from "./helpers/test-expect.ts";

const wasmDir = mkdtempSync(join(tmpdir(), "safety-core-bash-performance-"));
const bashTest = createBashTestHarness();
const { parseBashProgram } = bashTest;

beforeAll(async () => {
  mkdirSync(join(wasmDir, "node_modules"), { recursive: true });
  const packagedWasm = join(process.cwd(), "packages", "core", "tree-sitter-bash.wasm");
  copyFileSync(packagedWasm, join(wasmDir, "tree-sitter-bash.wasm"));
  symlinkSync(join(process.cwd(), "node_modules", "web-tree-sitter"), join(wasmDir, "node_modules", "web-tree-sitter"));
  await bashTest.initialize({
    grammarPath: join(wasmDir, "tree-sitter-bash.wasm"),
    runtimePath: join(wasmDir, "node_modules", "web-tree-sitter", "web-tree-sitter.wasm"),
  });
});

afterAll(() => rmSync(wasmDir, { force: true, recursive: true }));

for (const [name, budget, action] of [
  [
    "function-depth",
    "max-function-depth",
    () => analyze(functionChain(DEFAULT_BASH_ANALYSIS_LIMITS.maxFunctionDepth + 1)).outcome,
  ],
  ["nested-script-depth", "max-nested-script-depth", () => analyze(nestedSh()).outcome],
  ["steps", "max-steps", () => analyze(assignmentSequence(DEFAULT_BASH_ANALYSIS_LIMITS.maxSteps + 1)).outcome],
  ["work-items", "max-work-items", () => exhaustWorkItems(DEFAULT_BASH_ANALYSIS_LIMITS.maxWorkItems + 1)],
] as const) {
  test(`calibrates ${name} cap exhaustion within the supported one-second guideline`, () => {
    const measurement = measure(name, action);

    console.info(`Task 10 cap-exhaustion ${measurement.name}: ${measurement.milliseconds.toFixed(1)} ms`);
    expect(measurement.outcome).toMatchObject({ kind: "failure", reason: "analysis-failure", budget });
    expect(measurement.milliseconds).toBeLessThanOrEqual(1_000);
  });
}

test("reports the linear assignment-workload relationship used to calibrate maxSteps", () => {
  for (const maxSteps of [10_000, 15_000, 20_000, 25_000]) {
    const measurement = measure(
      `steps-${maxSteps}`,
      () =>
        analyze(assignmentSequence(maxSteps + 1), {
          ...DEFAULT_BASH_ANALYSIS_LIMITS,
          maxSteps,
          maxWorkItems: maxSteps + 2,
        }).outcome,
    );
    console.info(`Task 10 assignment calibration ${maxSteps}: ${measurement.milliseconds.toFixed(1)} ms`);
    expect(measurement.outcome).toMatchObject({ kind: "failure", reason: "analysis-failure", budget: "max-steps" });
  }
});

for (const [name, source] of [
  ["sequential-conditionals", conditionalSequence(64)],
  ["conditional-loop", `while condition; do ${conditionalSequence(16)}; done`],
  ["short-circuit-chain", Array.from({ length: 64 }, (_, index) => `command-${index}`).join(" && ")],
] as const) {
  test(`keeps the ${name} walker workload within the one-second guideline`, () => {
    const measurement = measure(name, () => analyze(source).outcome);

    console.info(`Branch-heavy ${measurement.name}: ${measurement.milliseconds.toFixed(1)} ms`);
    expect(measurement.outcome).toMatchObject({ kind: "indeterminate" });
    expect(measurement.milliseconds).toBeLessThanOrEqual(1_000);
  });
}

test("projects a long mixed short-circuit chain within the one-second guideline", () => {
  const source = Array.from({ length: 4_096 }, (_, index) => `command-${index}`)
    .map((command, index) => (index === 0 ? command : `${index % 2 === 0 ? "&&" : "||"} ${command}`))
    .join(" ");
  const measurement = measure("mixed-short-circuit-projection", () => parseBashProgram(source));

  console.info(`Branch-heavy ${measurement.name}: ${measurement.milliseconds.toFixed(1)} ms`);
  expect(measurement.outcome).toMatchObject({ kind: "program" });
  expect(measurement.milliseconds).toBeLessThanOrEqual(1_000);
});

function analyze(source: string, limits = DEFAULT_BASH_ANALYSIS_LIMITS) {
  const parsed = parseBashProgram(source);
  if (parsed.kind !== "program") {
    throw new Error("expected valid Bash performance fixture");
  }
  const environment = fromVerifiedInitialEnvironment(
    {},
    {
      functionDepth: limits.maxFunctionDepth,
      nestedScriptDepth: limits.maxNestedScriptDepth,
      steps: limits.maxSteps,
      workItems: limits.maxWorkItems,
    },
  );
  return runSteps(
    walkProgram(parsed, {
      environment,
      parser: bashTest.parser,
      dispatchCommand,
      preflightCommand,
    }),
    limits,
  );
}

function functionChain(depth: number): string {
  const definitions = Array.from({ length: depth }, (_, index) => {
    const child = index + 1 < depth ? `f${index + 1}` : ":";
    return `f${index}(){ ${child}; }`;
  });
  return [...definitions, "f0"].join("; ");
}

function nestedSh(): string {
  return 'CHILD=\'sh -c "$CHILD"\'; export CHILD; sh -c "$CHILD"';
}

function assignmentSequence(length: number): string {
  return Array.from({ length }, (_, index) => `VALUE=${index}`).join("; ");
}

function conditionalSequence(length: number): string {
  return Array.from({ length }, () => "if condition; then unknown-command; else unknown-command; fi").join("; ");
}

function exhaustWorkItems(length: number) {
  const state = fromInitialEnvironment();
  const target: DispatchTarget = Object.freeze({
    span: { start: 0, end: 0 },
    functionDepth: 0,
    nestedScriptDepth: 0,
    run: (received: Environment) =>
      Object.freeze({ kind: "result" as const, state: received, outcome: safe(), span: { start: 0, end: 0 } }),
  });
  return runSteps(
    Object.freeze({
      kind: "fork" as const,
      state,
      targets: Object.freeze(Array.from({ length }, () => target)),
      span: { start: 0, end: 0 },
    }),
  ).outcome;
}

function measure(name: string, action: () => unknown) {
  const started = performance.now();
  const outcome = action();
  return Object.freeze({ name, outcome, milliseconds: performance.now() - started });
}
