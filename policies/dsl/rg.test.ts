import { expect } from "../../packages/core/tests/helpers/test-expect.ts";
import { policyTestForFile } from "../../packages/core/src/policy/testing.ts";
import type { BashPolicyEvent, InvocationView, ValidatedBashPolicy } from "../../packages/core/src/policy/types.ts";

const policyTest = policyTestForFile(import.meta.url);

function decision(
  policy: ValidatedBashPolicy,
  executable: string,
  executionTarget: InvocationView["executionTarget"],
  argv: readonly string[] = [],
  assignments: InvocationView["assignments"] = {},
): string {
  const basename = executable.split("/").filter(Boolean).at(-1) ?? "";
  return policy.evaluate({
    kind: "invocation",
    executable: { kind: "known", value: executable },
    executionTarget,
    executableIdentity: {
      qualification: "incomplete",
      spelling: executable,
      basename,
      chain: [],
      failure: { kind: "not-found" },
    },
    argv: argv.map((value) => ({ kind: "known" as const, value })),
    environment: {},
    missingBindings: "unset",
    redirects: [],
    assignments,
    span: { start: 0, end: 0 },
    provenance: { route: ["direct"] },
    inPipeline: false,
    processEffect: "none",
  }).kind;
}

function rgInvocations(events: readonly BashPolicyEvent[]): InvocationView[] {
  return events.filter(
    (event): event is InvocationView =>
      event.kind === "invocation" &&
      event.executable?.kind === "known" &&
      event.executable.value.split("/").at(-1) === "rg",
  );
}

policyTest.test("permits complete external ripgrep searches and recognized argument forms", ({ policy }) => {
  for (const [executable, argv] of [
    ["rg", ["needle"]],
    ["rg", ["-n", "needle", "."]],
    ["rg", ["--line-number", "needle", "src", "tests"]],
    ["rg", ["-e", "-leading-pattern", "."]],
    ["rg", ["-e", "-"]],
    ["rg", ["-e", "--"]],
    ["rg", ["--regexp=needle", "-g", "*.ts", "src"]],
    ["rg", ["-f", "patterns.txt", "--type", "rust", "."]],
    ["rg", ["-ig", "*.ts", "needle", "."]],
    ["rg", ["needle", "--glob=*.rs", "-C3", "src"]],
    ["rg", ["needle", "--", "-dash-root"]],
    ["rg", ["--", "-dash-pattern", "src"]],
    ["rg", ["needle", "--hidden", "--no-ignore", "."]],
    ["rg", ["-m", "not-a-number", "needle"]],
    ["/nix/store/example-ripgrep/bin/rg", ["-F", "literal text", "."]],
  ] as const) {
    expect(decision(policy, executable, "external-path", argv), `${executable} ${argv.join(" ")}`).toBe("allow");
  }
});

policyTest.test(
  "permits data-flow shell forms while leaving other events and file checks independent",
  ({ policy, evaluate }) => {
    for (const source of [
      "rg -F needle <<< 'needle'",
      'pattern=needle; rg "$pattern" .',
      "rg -n needle . | rg -F needle",
      "rg needle 3<&0 0<&3",
      "rg needle <<'EOF'\nneedle\nEOF",
      "if rg needle .; then rg -n needle src; fi",
      "rg needle . > /tmp/rg-results",
      "rg needle < /tmp/rg-input",
    ]) {
      const result = evaluate(source);
      const invocations = rgInvocations(result.events);
      expect(invocations.length, source).toBeGreaterThan(0);
      for (const invocation of invocations) {
        expect(policy.evaluate(invocation).kind, source).toBe("allow");
      }
    }

    const redirected = evaluate("rg needle . > /tmp/rg-results");
    expect(redirected.fileAccesses?.length ?? 0).toBeGreaterThan(0);
    expect(redirected.decision).toBe("defer");

    const inputRedirect = evaluate("rg needle < /tmp/rg-input");
    expect(inputRedirect.fileAccesses?.some((access) => access.operation === "read")).toBe(true);
    expect(inputRedirect.decision).toBe("defer");

    const pipedFromBuiltin = evaluate("printf needle | rg needle");
    expect(policy.evaluate(rgInvocations(pipedFromBuiltin.events)[0]!).kind).toBe("allow");
    expect(pipedFromBuiltin.decision).toBe("defer");

    const pipedToOtherCommand = evaluate("rg needle . | sort");
    expect(policy.evaluate(rgInvocations(pipedToOtherCommand.events)[0]!).kind).toBe("allow");
    expect(pipedToOtherCommand.decision).toBe("defer");

    const descriptorZero = evaluate("rg needle 3<&0 0<&3");
    const invocation = rgInvocations(descriptorZero.events)[0]!;
    expect(invocation.argv.map((word) => (word.kind === "known" ? word.value : "?"))).toEqual(["needle"]);
    expect(policy.evaluate(invocation).kind).toBe("allow");
    expect(descriptorZero.decision).toBe("allow");
  },
);

policyTest.test(
  "permits output capture while deferring prefix assignments even with the same name",
  ({ policy, evaluate }) => {
    for (const source of [
      "result=$(rg -n needle .)",
      "result=$(command rg -n needle .)",
      "result=$(rg -n needle . | rg needle .)",
    ]) {
      const result = evaluate(source);
      for (const invocation of rgInvocations(result.events)) {
        expect(invocation.assignments, source).toHaveProperty("result");
        expect(invocation.prefixAssignments, source).toEqual({});
        expect(policy.evaluate(invocation).kind, source).toBe("allow");
      }
    }
    expect(evaluate("result=$(rg needle .)").decision).toBe("allow");

    for (const source of [
      "RIPGREP_CONFIG_PATH=other rg needle .",
      "result=$(result=other rg needle .)",
      'result=other echo "$(rg needle .)"',
    ]) {
      const invocation = rgInvocations(evaluate(source).events)[0]!;
      expect(Object.keys(invocation.prefixAssignments ?? {}), source).not.toEqual([]);
      expect(policy.evaluate(invocation).kind, source).toBe("defer");
    }
    expect(evaluate("OTHER=value result=$(rg needle .)").decision).toBe("defer");
  },
);

policyTest.property(
  "capture names do not affect approval, but any prefix assignment defers",
  { cases: 64, seed: 26 },
  ({ policy, evaluate, random, index }) => {
    const name = `result_${index}`;
    const source = random.boolean() ? `${name}=$(rg needle .)` : `${name}=$(${name}=value rg needle .)`;
    const invocation = rgInvocations(evaluate(source).events)[0]!;
    expect(invocation.assignments, source).toHaveProperty(name);
    expect(policy.evaluate(invocation).kind, source).toBe(source.includes("=value rg") ? "defer" : "allow");
  },
);

policyTest.test(
  "defers unknown command-substitution-derived patterns and malformed here-documents",
  ({ policy, evaluate }) => {
    const unknownPattern = evaluate('rg "$(printf needle)" .');
    const unresolved = rgInvocations(unknownPattern.events)[0];
    expect(unresolved?.argv.some((word) => word.kind === "unknown")).toBe(true);
    expect(policy.evaluate(unresolved!).kind).toBe("defer");

    const heredoc = evaluate("rg needle <<'EOF'\nneedle\nEOF");
    expect(heredoc.events.some((event) => event.kind === "execution-gap")).toBe(false);
    expect(rgInvocations(heredoc.events)[0]?.io?.["0"]).toEqual({
      kind: "here-document",
      content: { kind: "known", value: "needle\n" },
    });
    expect(policy.evaluate(rgInvocations(heredoc.events)[0]!).kind).toBe("allow");
    expect(heredoc.fileAccesses).toEqual([]);
    expect(heredoc.decision).toBe("allow");
    expect(evaluate("rg needle <<EOF\nunterminated\n").decision).toBe("defer");
  },
);

policyTest.test(
  "process substitutions follow argv knownness and require independent producer coverage",
  ({ policy, evaluate }) => {
    const processSubstitutionRoot = evaluate("rg needle <(printf needle)");
    const unknownRoot = rgInvocations(processSubstitutionRoot.events)[0]!;
    expect(unknownRoot.argv.some((word) => word.kind === "unknown")).toBe(true);
    expect(policy.evaluate(unknownRoot).kind).toBe("defer");
    expect(
      processSubstitutionRoot.events.some(
        (event) =>
          event.kind === "invocation" && event.executable?.kind === "known" && event.executable.value === "printf",
      ),
    ).toBe(true);
    expect(processSubstitutionRoot.decision).toBe("defer");

    const processSubstitutionInput = evaluate("rg needle < <(printf needle)");
    const knownRg = rgInvocations(processSubstitutionInput.events)[0]!;
    expect(knownRg.argv.every((word) => word.kind === "known")).toBe(true);
    expect(policy.evaluate(knownRg).kind).toBe("allow");
    expect(
      processSubstitutionInput.events.some(
        (event) =>
          event.kind === "invocation" && event.executable?.kind === "known" && event.executable.value === "printf",
      ),
    ).toBe(true);
    expect(processSubstitutionInput.fileAccesses).toEqual([]);
    expect(processSubstitutionInput.decision).toBe("defer");
  },
);

policyTest.test(
  "process-substitution output sinks are allowed when their command is independently allowed",
  { enabledPolicies: ["./tee.policy.json"] },
  ({ policy, evaluate }) => {
    const result = evaluate("rg needle . > >(tee /tmp/synthetic-rg-output)");
    const rg = rgInvocations(result.events)[0]!;
    const tee = result.events.find(
      (event) => event.kind === "invocation" && event.executable?.kind === "known" && event.executable.value === "tee",
    );
    expect(policy.evaluate(rg).kind).toBe("allow");
    expect(tee).toBeDefined();
    expect(result.fileAccesses).toEqual([]);
    expect(result.decision).toBe("allow");
  },
);

policyTest.test("defers script-written or unknown-origin RIPGREP_CONFIG_PATH", ({ policy, evaluate }) => {
  const result = evaluate("env RIPGREP_CONFIG_PATH=/tmp/synthetic-rg.conf rg needle .");
  const rg = rgInvocations(result.events)[0]!;
  expect(
    result.events.some(
      (event) => event.kind === "invocation" && event.executable?.kind === "known" && event.executable.value === "env",
    ),
  ).toBe(true);
  expect(policy.evaluate(rg).kind).toBe("defer");
  expect(result.decision).toBe("defer");

  const unknownOrigin = evaluate("rg needle .", {
    initialEnvironment: {
      kind: "filtered",
      values: { PATH: "/nix/store/ma45yy5f1xg19xcxx55z16qlhl180dp3-ripgrep-16.0.0/bin" },
      unset: [],
    },
  });
  expect(policy.evaluate(rgInvocations(unknownOrigin.events)[0]!).kind).toBe("defer");
});

policyTest.test("defers unknown modes, incomplete patterns, assignments, and non-external targets", ({ policy }) => {
  for (const argv of [
    [],
    ["--files"],
    ["--pre=cat", "needle"],
    ["--replace=x", "needle"],
    ["--config", "rg.conf", "needle"],
    ["--regexp", ""],
    ["--glob=", "needle"],
    ["-f", "-"],
    ["-f-"],
    ["--file=-"],
    ["--"],
    ["-.", "needle"],
    ["-z", "needle"],
  ]) {
    expect(decision(policy, "rg", "external-path", argv), argv.join(" ")).toBe("defer");
  }

  expect(decision(policy, "rg", "external-path", ["needle"], { PREFIX: { kind: "known", value: "yes" } })).toBe(
    "defer",
  );
  for (const target of ["shell-function", "builtin", "unresolved"] as const) {
    expect(decision(policy, "rg", target, ["needle"]), target).toBe("defer");
  }
  expect(decision(policy, "grep", "external-path", ["needle"])).toBe("ignore");
  expect(decision(policy, "rg.exe", "external-path", ["needle"])).toBe("ignore");
});

policyTest.test(
  "defers shell-function shadowing and accepts command rg when it resolves externally",
  ({ policy, evaluate }) => {
    const shadowed = evaluate("rg() { :; }; rg needle .");
    expect(shadowed.decision).toBe("defer");
    const shadowedEvent = rgInvocations(shadowed.events)[0];
    expect(shadowedEvent?.executionTarget).toBe("shell-function");
    expect(policy.evaluate(shadowedEvent!).kind).toBe("defer");

    const bypassed = evaluate("rg() { :; }; command rg needle .");
    const externalRg = rgInvocations(bypassed.events).find((event) => event.executionTarget === "external-path");
    expect(externalRg).toBeDefined();
    expect(policy.evaluate(externalRg!).kind).toBe("allow");
    expect(bypassed.decision).toBe("defer");
  },
);

policyTest.property(
  "equivalent aliases, option orderings, clusters, value forms, and roots stay permitted",
  { cases: 64, seed: 16 },
  ({ policy, random, index }) => {
    const pattern = random.pick(["needle", "literal text", "regex[0-9]+"]);
    const root = random.pick([".", "src", "tests", "/tmp/tree", "-"]);
    const forms = [
      ["-e", pattern],
      [`-e${pattern}`],
      [`--regexp=${pattern}`],
      ["-f", "patterns.txt"],
      ["-fpatterns.txt"],
      ["--file=patterns.txt"],
    ];
    const optionForms = [
      ["-n"],
      ["--line-number"],
      ["-F"],
      ["--fixed-strings"],
      ["-g", "*.ts"],
      ["-g*.ts"],
      ["--glob=*.ts"],
      ["-C", "2"],
      ["-C2"],
      ["--context=2"],
      ["-t", "rust"],
      ["--type=rust"],
      ["-inF"],
    ];
    const command = random.pick(forms);
    const flags = random.pick(optionForms);
    const argv = random.boolean() ? [...command, ...flags, root] : [...flags, ...command, root];
    expect(decision(policy, random.pick(["rg", "/usr/bin/rg"]), "external-path", argv), `case ${index}`).toBe("allow");
  },
);

policyTest.property(
  "repeated regexp and pattern-file sources can be combined",
  { cases: 32, seed: 19 },
  ({ policy, random, index }) => {
    const pattern = random.pick(["needle", "TODO", "regex[0-9]+"]);
    const regexp = random.pick([["-e", pattern], [`-e${pattern}`], [`--regexp=${pattern}`]]);
    const patternFile = random.pick([["-f", "patterns.txt"], ["-fpatterns.txt"], ["--file=patterns.txt"]]);
    const argv = random.boolean() ? [...regexp, ...patternFile, "src"] : [...patternFile, "src", ...regexp];
    expect(decision(policy, "rg", "external-path", argv), `case ${index}`).toBe("allow");
  },
);

policyTest.property(
  "unreviewed or empty option values never become an allow",
  { cases: 64, seed: 17 },
  ({ policy, random, index }) => {
    const option = random.pick(["--regexp", "--file", "--glob", "--iglob", "--type", "-C", "-m"]);
    const argv = [option, "", "needle"];
    expect(decision(policy, "rg", "external-path", argv), `case ${index}: ${argv.join(" ")}`).toBe("defer");
  },
);

policyTest.property(
  "short/long spellings and option placement preserve the search decision",
  { cases: 64, seed: 18 },
  ({ policy, random, index }) => {
    const pattern = random.pick(["needle", "TODO", "value"]);
    const root = random.pick([".", "src", "tests"]);
    const pairs = [
      ["-i", "--ignore-case"],
      ["-F", "--fixed-strings"],
      ["-v", "--invert-match"],
      ["-n", "--line-number"],
      ["-H", "--with-filename"],
      ["-o", "--only-matching"],
    ] as const;
    const [short, long] = random.pick(pairs);
    const argv = random.boolean() ? [short, pattern, root] : [pattern, long, root];
    expect(decision(policy, "rg", "external-path", argv), `case ${index}`).toBe("allow");
  },
);
