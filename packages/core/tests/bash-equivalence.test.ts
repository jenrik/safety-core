import { afterAll, beforeAll, expect, test } from "bun:test";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { analyzeBashWithPolicies } from "../src/authorization.ts";
import { type BashPolicyEvent, type InvocationView } from "../src/policy/types.ts";
import { initBashParser } from "../src/shell.ts";
import {
  assertEquivalentOracleFinalBindings,
  assertEquivalentOracleTrace,
  type BashOracleFinalBinding,
  runBashOracle,
  runBashOracleWithFinalBindings,
} from "./helpers/bash-oracle.ts";

const wasmDir = mkdtempSync(join(tmpdir(), "safety-core-bash-equivalence-"));

beforeAll(async () => {
  mkdirSync(join(wasmDir, "node_modules"), { recursive: true });
  const packagedWasm = join(process.cwd(), "packages", "core", "tree-sitter-bash.wasm");
  copyFileSync(
    existsSync(packagedWasm)
      ? packagedWasm
      : join(process.cwd(), "node_modules", "tree-sitter-bash", "tree-sitter-bash.wasm"),
    join(wasmDir, "tree-sitter-bash.wasm"),
  );
  symlinkSync(join(process.cwd(), "node_modules", "web-tree-sitter"), join(wasmDir, "node_modules", "web-tree-sitter"));
  await initBashParser(wasmDir);
});

afterAll(() => rmSync(wasmDir, { force: true, recursive: true }));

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
  expect(Object.hasOwn(trace[0]?.environment ?? {}, "SHELLOPTS")).toBeTrue();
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

test.each([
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
])("matches real Bash when it %s", async (_name, source) => {
  await expectEquivalent(source, { BASE: "root" }, ["BASE", "X"]);
});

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

test.each([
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
])("matches Bash when descriptor-zero redirects appear at the %s", async (_position, source) => {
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
  const executable = Bun.which(name);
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
