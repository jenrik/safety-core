import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after as afterAll, before as beforeAll, test } from "node:test";
import { analyzeBashWithPolicies as analyzeWithParser } from "../src/authorization.ts";
import { compilePolicyDocument } from "../src/policy/dsl/compile.ts";
import { createDslPolicy } from "../src/policy/dsl/evaluate.ts";
import { validatePolicyDocument } from "../src/policy/dsl/validate.ts";
import { type BashPolicyEvent, type InvocationView } from "../src/policy/types.ts";
import { BundledBashParser, resolveBundledBashAssets } from "../src/shell.ts";
import { createBashTestHarness } from "./bash-analysis-helpers.ts";
import {
  assertEquivalentOracleFinalBindings,
  assertEquivalentOracleTrace,
  type BashOracleFinalBinding,
  findExecutable,
  runBashOracle,
  runBashOracleWithFinalBindings,
} from "./helpers/bash-oracle.ts";
import { expect } from "./helpers/test-expect.ts";

const wasmDir = mkdtempSync(join(tmpdir(), "safety-core-bash-equivalence-"));
const bashTest = createBashTestHarness();
const { analyzeBashWithPolicies } = bashTest;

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

const bracketPolicy = createDslPolicy(
  compilePolicyDocument(
    validatePolicyDocument(
      JSON.parse(readFileSync(new URL("../../../policies/dsl/bash/bash-test.policy.json", import.meta.url), "utf8")),
    ),
  ),
  "/policies/dsl/bash/bash-test.policy.json",
);

test("Bash bracket and test predicates expose equivalent policy-visible builtin invocations", async () => {
  for (const [predicate, argv] of [
    ["test -r /dev/null", ["-r", "/dev/null"]],
    ["[ -r /dev/null ]", ["-r", "/dev/null", "]"]],
    ["test -n value", ["-n", "value"]],
    ["[ -n value ]", ["-n", "value", "]"]],
    ["[ value == value ]", ["value", "==", "value", "]"]],
  ] as const) {
    assertEquivalentOracleTrace(await runBashOracle(`if ${predicate}; then record-command yes; fi`), [
      { argv: ["yes"], environment: {} },
    ]);
    const result = analyzeBashWithPolicies({
      source: predicate,
      initialEnvironment: { kind: "verified", values: {} },
      policies: [bracketPolicy],
    });
    expect(result.decision, predicate).toBe("allow");
    expect(invocationEvents(result.events), predicate).toMatchObject([
      {
        executable: { kind: "known", value: predicate.startsWith("[") ? "[" : "test" },
        executionTarget: "builtin",
        argv: argv.map((value) => ({ kind: "known", value })),
        span: { start: 0, end: predicate.length },
      },
    ]);
  }
});

test("property: independent parsers preserve policy outcomes for valid and malformed commands", async () => {
  const assets = resolveBundledBashAssets(import.meta.url);
  const first = await BundledBashParser.create({
    grammarPath: join(wasmDir, "tree-sitter-bash.wasm"),
    runtimePath: assets.runtimePath,
  });
  const second = await BundledBashParser.create(assets);

  for (let index = 0; index < 64; index++) {
    for (const source of [
      `[ -e ./missing-${index} ]`,
      `test -r ./missing-${index}`,
      `echo prefix-${index}; if true; then broken`,
    ]) {
      const options = {
        source,
        initialEnvironment: { kind: "verified" as const, values: {} },
        policies: [bracketPolicy],
      };
      const firstResult = analyzeWithParser({ ...options, parser: first });
      const secondResult = analyzeWithParser({ ...options, parser: second });
      expect(firstResult, source).toEqual(secondResult);
    }
  }
});

test("bracket redirects retain policy coverage and file checks", () => {
  const source = "[ -r /dev/null ] > ./result";
  const result = analyzeBashWithPolicies({
    source,
    initialEnvironment: { kind: "verified", values: {} },
    policies: [bracketPolicy],
  });
  expect(invocationEvents(result.events)).toMatchObject([
    {
      executable: { kind: "known", value: "[" },
      argv: [{ value: "-r" }, { value: "/dev/null" }, { value: "]" }],
      redirects: [{ kind: "output", target: { kind: "known", value: "./result" } }],
      span: { start: 0, end: source.length },
    },
  ]);
  expect(result.decision).toBe("defer");
  expect(result.fileAccesses).toHaveLength(1);
});

test("property: bracket and test metadata predicates share builtin policy results", async () => {
  for (let index = 0; index < 64; index++) {
    for (const prefix of ["test", "["] as const) {
      const source = `${prefix} -e ./missing-${index}${prefix === "[" ? " ]" : ""}`;
      const result = analyzeBashWithPolicies({
        source,
        initialEnvironment: { kind: "verified", values: {} },
        policies: [bracketPolicy],
      });
      expect(result.decision, source).toBe("allow");
      expect(invocationEvents(result.events)[0]?.argv.at(-1), source).toEqual({
        kind: "known",
        value: prefix === "[" ? "]" : `./missing-${index}`,
      });
      if (index < 8) {
        assertEquivalentOracleTrace(
          await runBashOracle(`if ${source}; then record-command yes; else record-command no; fi`),
          [{ argv: ["no"], environment: {} }],
        );
      }
    }
  }
});

test("bracket termination, shell operators, and non-direct calls never gain automatic authorization", () => {
  for (const source of [
    "[ foo",
    "[foo]",
    "[foo ]",
    "[ foo]",
    "[ a > /dev/null ]",
    "[ a < /dev/null ]",
    "[ ( x ) ]",
    "[ a & b ]",
    "builtin [ foo ]",
    "command [ foo ]",
  ]) {
    const result = analyzeBashWithPolicies({
      source,
      initialEnvironment: { kind: "verified", values: {} },
      policies: [bracketPolicy],
    });
    expect(result.decision, source).toBe("defer");
    if (source.startsWith("[")) {
      expect(result.events, source).not.toContainEqual(
        expect.objectContaining({
          kind: "invocation",
          executable: { kind: "known", value: "[" },
          executionTarget: "builtin",
        }),
      );
    }
  }
});

test("local bracket functions shadow the builtin and expose their bodies to policy", async () => {
  for (const declaration of [
    'function [ { record-command shadow "$@"; }',
    'function [() { record-command shadow "$@"; }',
    '[(){ record-command shadow "$@"; }',
  ]) {
    const source = `${declaration}; [ -r ./file ]`;
    assertEquivalentOracleTrace(await runBashOracle(source), [
      { argv: ["shadow", "-r", "./file", "]"], environment: {} },
    ]);
    const result = analyzeBashWithPolicies({
      source,
      initialEnvironment: { kind: "verified", values: {} },
      policies: [bracketPolicy],
    });
    expect(result.decision, source).toBe("defer");
    expect(invocationEvents(result.events)[0], source).toMatchObject({
      executable: { kind: "known", value: "[" },
      executionTarget: "shell-function",
    });
  }
  for (const declaration of ["function '['", "function \\["]) {
    const source = `${declaration} { :; }; [ -r ./file ]`;
    expect(
      analyzeBashWithPolicies({
        source,
        initialEnvironment: { kind: "verified", values: {} },
        policies: [bracketPolicy],
      }).decision,
      source,
    ).toBe("defer");
  }
  for (let index = 0; index < 32; index++) {
    const source = `function [ { record-command shadow; }; [ -r ./file-${index} ]`;
    const result = analyzeBashWithPolicies({
      source,
      initialEnvironment: { kind: "verified", values: {} },
      policies: [bracketPolicy],
    });
    expect(result.decision, source).toBe("defer");
    expect(invocationEvents(result.events), source).toMatchObject([
      {
        executable: { kind: "known", value: "[" },
        executionTarget: "shell-function",
        argv: [{ value: "-r" }, { value: `./file-${index}` }, { value: "]" }],
        span: { start: source.indexOf("[ -r"), end: source.length },
      },
      { executable: { kind: "known", value: "record-command" } },
    ]);
  }
  assertEquivalentOracleTrace(await runBashOracle("test(){ record-command shadow; }; test -r ./file"), [
    { argv: ["shadow"], environment: {} },
  ]);
  const shadow = analyzeBashWithPolicies({
    source: "test(){ record-command shadow; }; test -r ./file",
    initialEnvironment: { kind: "verified", values: {} },
    policies: [bracketPolicy],
  });
  expect(shadow.decision).toBe("defer");
  expect(invocationEvents(shadow.events)[0]).toMatchObject({
    executable: { kind: "known", value: "test" },
    executionTarget: "shell-function",
  });
});

test("unset -f restores builtin bracket lookup", async () => {
  const source = "function [ { :; }; unset -f '['; [ -r /dev/null ]";
  assertEquivalentOracleTrace(await runBashOracle(`${source} && record-command builtin`), [
    { argv: ["builtin"], environment: {} },
  ]);
  const result = analyzeBashWithPolicies({
    source,
    initialEnvironment: { kind: "verified", values: {} },
    policies: [bracketPolicy],
  });
  expect(invocationEvents(result.events).at(-1)).toMatchObject({
    executable: { kind: "known", value: "[" },
    executionTarget: "builtin",
  });
});

test("substitutions in bracket operands remain independently policy-visible", async () => {
  for (const source of ['test "$(record-command nested)"', '[ "$(record-command nested)" ]']) {
    assertEquivalentOracleTrace(await runBashOracle(`${source}; :`), [{ argv: ["nested"], environment: {} }]);
    const result = analyzeBashWithPolicies({
      source,
      initialEnvironment: { kind: "verified", values: {} },
      policies: [bracketPolicy],
    });
    expect(result.decision, source).toBe("defer");
    expect(recordedCommandEvents(result.events), source).toHaveLength(1);
    expect(invocationEvents(result.events).at(-1)?.argv[0], source).toMatchObject({ kind: "unknown" });
  }
});

test("records a command-local assignment overlay under an empty Bash environment", async () => {
  const trace = await runBashOracle('F=BAR D=GAR record-command "$D" "$F"', { BASE: "root" });

  assertEquivalentOracleTrace(trace, [
    {
      argv: ["", ""],
      environment: { BASE: "root", D: "GAR", F: "BAR" },
    },
  ]);
});

test("records an invocation with no arguments", async () => {
  assertEquivalentOracleTrace(await runBashOracle("record-command"), [{ argv: [], environment: {} }]);
});

test("records inherited and command-local exported variables for generated fixtures", async () => {
  const random = lcg(0x0bac_1e55);

  for (let index = 0; index < 32; index++) {
    const inheritedName = `FIXTURE_${index}_${random()}`;
    const inheritedValue = `inherited-${random()}`;
    const localValue = `local-${random()}`;
    const trace = await runBashOracle(`LOCAL=${localValue} record-command stable`, {
      [inheritedName]: inheritedValue,
    });

    assertEquivalentOracleTrace(trace, [
      {
        argv: ["stable"],
        environment: { [inheritedName]: inheritedValue, LOCAL: localValue },
      },
    ]);
  }
});

test("records exported variables with additional Bash attributes", async () => {
  const trace = await runBashOracle("export SHELLOPTS; record-command stable");

  expect(trace).toHaveLength(1);
  expect(Object.hasOwn(trace[0]?.environment ?? {}, "SHELLOPTS")).toBe(true);
});

test("reserves oracle PATH and trace controls after caller test environment", async () => {
  const trace = await runBashOracle("record-command stable", {
    BASH_ORACLE_TRACE: "caller-controlled",
    PATH: "caller-controlled",
  });

  assertEquivalentOracleTrace(trace, [{ argv: ["stable"], environment: {} }]);
});

test("reserves BASH_ENV so noninteractive Bash cannot inject a fixture command", async () => {
  const directory = mkdtempSync(join(tmpdir(), "safety-core-bash-startup-"));
  const startup = join(directory, "startup.bash");
  writeFileSync(startup, "record-command injected\n");
  try {
    const trace = await runBashOracle("record-command requested", { BASH_ENV: startup });

    assertEquivalentOracleTrace(trace, [{ argv: ["requested"], environment: {} }]);
  } finally {
    rmSync(directory, { force: true, recursive: true });
  }
});

test("matches GNU timeout informational options without running their operands", async () => {
  const timeout = shellQuote(requiredExecutable("timeout"));
  const options = ["--help", "--h", "--he", "--hel", "--version", "--vers", "--versi", "--versio"];
  const source = options.map((option) => `${timeout} ${option} 1s record-command`).join("; ");

  assertEquivalentOracleTrace(await runBashOracle(source), []);
  const result = analyzeBashWithPolicies({
    source,
    initialEnvironment: { kind: "verified", values: {} },
    policies: [],
  });
  expect(recordedCommandEvents(result.events)).toHaveLength(0);
});

test("matches GNU env null-output option errors without running their command operands", async () => {
  const env = shellQuote(requiredExecutable("env"));
  const options = ["-0", "--null", "--nul", "-i0", "-0v"];
  const source = options.map((option) => `${env} ${option} record-command || :`).join("; ");

  assertEquivalentOracleTrace(await runBashOracle(source), []);
  const result = analyzeBashWithPolicies({
    source,
    initialEnvironment: { kind: "verified", values: {} },
    policies: [],
  });
  expect(recordedCommandEvents(result.events)).toHaveLength(0);
});

test("captures a redacted final shell-binding snapshot without values", async () => {
  const oracle = await runBashOracleWithFinalBindings("X=one; export Y=two; unset Z", { BASE: "root" }, [
    "BASE",
    "X",
    "Y",
    "Z",
  ]);

  assertEquivalentOracleFinalBindings(oracle.finalBindings, {
    BASE: { kind: "set", exported: true },
    X: { kind: "set", exported: false },
    Y: { kind: "set", exported: true },
    Z: { kind: "unset", exported: false },
  });
  expect(JSON.stringify(oracle.finalBindings)).not.toContain("one");
  expect(JSON.stringify(oracle.finalBindings)).not.toContain("two");
});

test("redacts recorded values from equivalence mismatch diagnostics", () => {
  const marker = "must-not-appear-in-diagnostics";
  let message = "";
  try {
    assertEquivalentOracleTrace([{ argv: [marker], environment: { SAMPLE: marker } }], [{ argv: [], environment: {} }]);
  } catch (error) {
    message = error instanceof Error ? error.message : "";
  }

  expect(message).toContain("Redacted Bash oracle trace mismatch");
  expect(message).not.toContain(marker);
});

test("matches real Bash by expanding same-command words before prefix assignments", async () => {
  const source = 'F=BAR D=GAR record-command "$D" "$F"';
  await expectEquivalent(source, { BASE: "root" }, ["BASE", "D", "F"]);
});

for (const [name, source] of [
  ["persists standalone assignments", 'X=one; record-command "$X"; X=two; record-command "$X"'],
  ["uses dynamically scoped function bindings", 'X=outer; f(){ record-command "$X"; }; X=inner f; record-command "$X"'],
  [
    "keeps local bindings inside a function",
    'X=outer; f(){ local X=inner; record-command "$X"; }; f; record-command "$X"',
  ],
  ["models export and unset", 'export X=one; record-command "$X"; unset X; record-command "$X"'],
  ["retains brace group writes", 'X=outer; { X=group; }; record-command "$X"'],
  ["isolates subshell writes", 'X=outer; ( X=child; record-command "$X"; ); record-command "$X"'],
  [
    "merges conditionals with identical writes",
    'X=before; if :; then X=joined; else X=joined; fi; record-command "$X"',
  ],
  ["walks a transparent command wrapper", 'X=wrapped; command record-command "$X"'],
] as const) {
  test(`matches real Bash when it ${name}`, async () => {
    await expectEquivalent(source, { BASE: "root" }, ["BASE", "X"]);
  });
}

test("matches generated supported programs from a deterministic grammar", async () => {
  const random = lcg(0x5afe_c0de);
  const variants = new Set<string>();

  for (let index = 0; index < 48; index++) {
    const generated = generatedProgram(random, index);
    variants.add(generated.variant);
    await expectEquivalent(generated.source, { BASE: "root" }, ["BASE", "X"]);
  }
  expect(variants).toEqual(
    new Set(["assignment-group", "dynamic-function", "export-unset", "subshell", "conditional", "wrapper"]),
  );
});

for (const [position, source] of [
  ["prefix", "0<<<accepted record-command prefix"],
  ["prefix without arguments", "0<<<accepted record-command"],
  ["suffix", "record-command suffix 0<<<accepted"],
  ["duplicated", "0<<<first record-command duplicated 0<<<second"],
  ["here-string and duplication", "record-command <<<accepted 3<&0 0<&3"],
  ["prefix file input", "0</dev/null record-command prefix"],
  ["suffix file output", "record-command suffix 0>/dev/null"],
  ["consecutive duplication", "3<<<accepted record-command consecutive 0<&3"],
  ["mixed operators", "3<<<accepted record-command mixed 0<&3 1>/dev/null"],
  ["spaced argument", "record-command 0 <<<accepted"],
] as const) {
  test(`matches Bash when descriptor-zero redirects appear at the ${position}`, async () => {
    await expectEquivalent(source, {}, []);
    const result = analyzeBashWithPolicies({
      source,
      initialEnvironment: { kind: "verified", values: {} },
      policies: [],
    });
    expect(result.analysis.complete, source).toBe(true);
    expect(
      result.events.some((event) => event.kind === "execution-gap"),
      source,
    ).toBe(false);
    expect(
      invocationEvents(result.events).map((event) => event.executable),
      source,
    ).toEqual([{ kind: "known", value: "record-command" }]);
  });
}

test("property: generated descriptor-zero placements match Bash argv", async () => {
  for (let index = 0; index < 32; index++) {
    const argument = `argument-${index}`;
    const source = [
      `0<<<input-${index} record-command ${argument}`,
      `record-command ${argument} 0<<<input-${index}`,
      `3<<<input-${index} record-command ${argument} 0<&3`,
      `0</dev/null record-command ${argument} 1>/dev/null`,
    ][index % 4]!;
    await expectEquivalent(source, {}, []);
  }
});

test("keeps unsupported mutation neutral and taints subsequent expansion", () => {
  const result = analyzeBashWithPolicies({
    source: 'X=known; eval "$PAYLOAD"; record-command "$X"',
    initialEnvironment: { kind: "verified", values: { BASE: "root" } },
    policies: [],
  });
  const invocations = invocationEvents(result.events).filter(
    (event) => event.executable?.kind === "known" && event.executable.value === "record-command",
  );

  expect(result.decision).not.toBe("deny");
  expect(invocations).toHaveLength(1);
  expect(invocations[0]?.argv).toEqual([expect.objectContaining({ kind: "unknown" })]);
});

async function expectEquivalent(
  source: string,
  environment: Readonly<Record<string, string>>,
  finalBindingNames: readonly string[] = [],
) {
  const oracle =
    finalBindingNames.length > 0
      ? await runBashOracleWithFinalBindings(source, environment, finalBindingNames)
      : { trace: await runBashOracle(source, environment), finalBindings: undefined };
  const result = analyzeBashWithPolicies({
    source: finalBindingNames.length > 0 ? `${source}\ncapture-final` : source,
    initialEnvironment: { kind: "verified", values: environment },
    policies: [],
  });
  const allInvocations = invocationEvents(result.events);
  const invocations = allInvocations.filter(
    (event) => event.executable?.kind === "known" && event.executable.value === "record-command",
  );
  const finalEvent = allInvocations.find(
    (event) => event.executable?.kind === "known" && event.executable.value === "capture-final",
  );

  expect(result.decision).not.toBe("deny");
  assertEquivalentOracleTrace(renderInvocations(invocations, ["BASE", "D", "EXPORTED", "F", "X"]), oracle.trace);
  if (oracle.finalBindings) {
    expect(finalEvent).toBeDefined();
    assertEquivalentOracleFinalBindings(renderFinalBindings(finalEvent!, finalBindingNames), oracle.finalBindings);
  }
}

function invocationEvents(events: readonly BashPolicyEvent[]): InvocationView[] {
  return events.filter((event): event is InvocationView => event.kind === "invocation");
}

function recordedCommandEvents(events: readonly BashPolicyEvent[]): InvocationView[] {
  return invocationEvents(events).filter(
    (event) => event.executable?.kind === "known" && event.executable.value === "record-command",
  );
}

function requiredExecutable(name: string): string {
  const executable = findExecutable(name);
  if (!executable) {
    throw new Error(`GNU coreutils ${name} is required for Bash-oracle tests`);
  }
  return executable;
}

function shellQuote(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

function renderInvocations(invocations: readonly InvocationView[], names: readonly string[]) {
  return invocations.map((cursor) => ({
    argv: cursor.argv.map((word) => (word.kind === "known" ? word.value : "<unknown>")),
    environment: Object.fromEntries(
      names.flatMap((name) => {
        const value = cursor.environment[name];
        return cursor.exportedEnvironment?.[name] && value?.kind === "known" ? [[name, value.value]] : [];
      }),
    ),
  }));
}

function renderFinalBindings(
  cursor: InvocationView,
  names: readonly string[],
): Readonly<Record<string, BashOracleFinalBinding>> {
  return Object.fromEntries(
    names.map((name) => {
      const value = cursor.environment[name];
      const unset = value?.kind === "unset" || (value === undefined && cursor.missingBindings === "unset");
      return [
        name,
        unset
          ? ({ kind: "unset", exported: false } satisfies BashOracleFinalBinding)
          : ({ kind: "set", exported: cursor.exportedEnvironment?.[name] ?? false } satisfies BashOracleFinalBinding),
      ];
    }),
  );
}

function generatedProgram(random: () => number, index: number): { readonly variant: string; readonly source: string } {
  const first = `one_${index}_${random()}`;
  const second = `two_${index}_${random()}`;
  const child = `child_${index}_${random()}`;
  const variants = [
    ["assignment-group", [`X=${first}`, 'record-command "$X"', `{ X=${second}; }`, 'record-command "$X"']],
    ["dynamic-function", [`X=${first}`, `f(){ record-command "$X"; }`, `X=${second} f`, 'record-command "$X"']],
    ["export-unset", [`export X=${first}`, 'record-command "$X"', "unset X", 'record-command "$X"']],
    ["subshell", [`X=${first}`, `( X=${child}; record-command "$X" )`, 'record-command "$X"']],
    ["conditional", [`X=${first}`, `if :; then X=${second}; else X=${second}; fi`, 'record-command "$X"']],
    ["wrapper", [`X=${first}`, 'command record-command "$X"']],
  ] as const;
  const [variant, statements] = variants[index % variants.length]!;
  return { variant, source: statements.join("; ") };
}

function lcg(seed: number): () => number {
  let state = seed;
  return () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state;
  };
}
