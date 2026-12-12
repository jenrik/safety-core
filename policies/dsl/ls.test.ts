import { expect } from "bun:test";
import { policyTestForFile } from "../../packages/core/src/policy/testing.ts";
import type { InvocationView, ValidatedBashPolicy } from "../../packages/core/src/policy/types.ts";

const policyTest = policyTestForFile(import.meta.url);

function decision(
  policy: ValidatedBashPolicy,
  executable: string,
  executionTarget: InvocationView["executionTarget"],
  argv: readonly string[] = [],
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
    assignments: {},
    span: { start: 0, end: 0 },
    provenance: { route: ["direct"] },
    inPipeline: false,
    processEffect: "none",
  }).kind;
}

policyTest.test("permits external coreutils listing spellings with every argument form", ({ policy }) => {
  for (const [executable, argv] of [
    ["ls", []],
    ["ls", ["-la"]],
    ["ls", ["--color=auto", "--quoting-style=shell-escape", "/tmp"]],
    ["ls", ["-d", "--", "-literal-name"]],
    ["ls", ["-l", "-h", "-S", "-t", "-r", "-1", "."]],
    ["ls", ["-R", "/any/dir"]],
    ["/nix/store/coreutils/bin/ls", ["-A", "/etc/shadow"]],
    ["dir", ["-C", "README.md"]],
    ["vdir", ["-l", "."]],
  ] as const) {
    expect(decision(policy, executable, "external-path", argv), `${executable} ${argv.join(" ")}`).toBe("allow");
  }
});

policyTest.test("permits arbitrary shell redirections attached to a listing invocation", ({ policy, evaluate }) => {
  for (const source of ["ls < input > output", "ls -l file 2>> errors", "ls <<< payload", "ls 3<input 4>output"]) {
    const invocation = externalInvocation(evaluate(source), "ls");
    expect(invocation.redirects.length, source).toBeGreaterThan(0);
    expect(policy.evaluate(invocation).kind, source).toBe("allow");
  }
});

policyTest.test("defers non-external selected targets and ignores other basenames", ({ policy }) => {
  for (const executable of ["ls", "dir", "vdir"]) {
    for (const target of ["builtin", "unresolved"] as const) {
      expect(decision(policy, executable, target), `${executable} ${target}`).toBe("defer");
    }
  }
  for (const executable of ["l", "list", "lsd", "ls.exe", "eza", "exa", "gls", "/usr/bin/gdir", "/usr/bin/vdir.exe"]) {
    expect(decision(policy, executable, "external-path"), executable).toBe("ignore");
  }
});

policyTest.test("denies shell-function shadowing and permits command to bypass it", ({ policy, evaluate }) => {
  for (const executable of ["ls", "dir", "vdir"]) {
    expect(decision(policy, executable, "shell-function", ["."]), executable).toBe("deny");
  }

  const local = evaluate("ls() { :; }; ls README.md");
  expect(local.decision).toBe("deny");
  expect(local.events).toContainEqual(
    expect.objectContaining({
      kind: "invocation",
      executable: { kind: "known", value: "ls" },
      executionTarget: "shell-function",
    }),
  );

  const inherited = evaluate("ls README.md", {
    initialEnvironment: { kind: "verified", values: { "BASH_FUNC_ls%%": "() { :; }" } },
  });
  expect(inherited.decision).toBe("deny");

  const bypassed = evaluate("ls() { :; }; command ls README.md");
  const externalLs = externalInvocation(bypassed, "ls");
  expect(externalLs.executionTarget).toBe("external-path");
  expect(policy.evaluate(externalLs).kind).toBe("allow");
});

policyTest.property(
  "arbitrary argument sequences do not change an external listing decision",
  { cases: 256, seed: 1 },
  ({ policy, random, index }) => {
    const words = ["", "--", "-R", "-la", "--color=always", "README.md", ".env", "credentials.json", "$(unknown)"];
    const argv = Array.from({ length: random.integer(0, 7) }, () => random.pick(words));
    const executable = random.pick([
      "ls",
      "/nix/store/coreutils/bin/ls",
      "/usr/bin/ls",
      "dir",
      "/usr/bin/dir",
      "vdir",
      "/usr/bin/vdir",
    ]);
    expect(decision(policy, executable, "external-path", argv), `case ${index}: ${executable} ${argv.join(" ")}`).toBe(
      "allow",
    );
  },
);

policyTest.property(
  "unselected basenames never receive a decision from this policy",
  { cases: 256, seed: 2 },
  ({ policy, random, index }) => {
    const suffixes = ["l", "list", "lsd", "ls.exe", "eza", "exa", "gls", "gdir", "vdir.exe"];
    const executable = random.pick([random.pick(suffixes), `/usr/bin/${random.pick(suffixes)}`]);
    expect(decision(policy, executable, "external-path"), `case ${index}: ${executable}`).toBe("ignore");
  },
);

function externalInvocation(result: { readonly events: readonly InvocationView[] }, name: string): InvocationView {
  const invocation = result.events.find(
    (event) =>
      event.kind === "invocation" &&
      event.executable?.kind === "known" &&
      event.executable.value === name &&
      event.executionTarget === "external-path",
  );
  if (!invocation) {
    throw new Error(`missing external ${name} invocation`);
  }
  return invocation;
}
