import { expect } from "../../packages/core/tests/helpers/test-expect.ts";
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

policyTest.test("permits the complete GNU coreutils 9.12 option inventory", ({ policy }) => {
  const forms = [
    ["-a", "--all"],
    ["-A", "--almost-all"],
    ["--author"],
    ["-b", "--escape"],
    ["--block-size=4K"],
    ["-B", "--ignore-backups"],
    ["-c"],
    ["-C"],
    ["-d", "--directory"],
    ["-D", "--dired"],
    ["-F"],
    ["-Falways"],
    ["--classify=always"],
    ["--file-type"],
    ["--format=across"],
    ["--full-time"],
    ["--group-directories-first"],
    ["-f"],
    ["-g"],
    ["-G", "--no-group"],
    ["-h", "--human-readable"],
    ["--si"],
    ["-H", "--dereference-command-line"],
    ["--dereference-command-line-symlink-to-dir"],
    ["--hide=*.tmp"],
    ["--hyperlink"],
    ["--hyperlink=always"],
    ["-i", "--inode"],
    ["-I*.tmp", "--ignore=*.tmp"],
    ["-k", "--kibibytes"],
    ["-l"],
    ["-L", "--dereference"],
    ["-m"],
    ["-n", "--numeric-uid-gid"],
    ["-N", "--literal"],
    ["-o"],
    ["--indicator-style=slash"],
    ["-p"],
    ["-q", "--hide-control-chars"],
    ["-Q", "--quote-name"],
    ["--quoting-style=shell-escape"],
    ["-r", "--reverse"],
    ["-R", "--recursive"],
    ["-s", "--size"],
    ["-S"],
    ["-t"],
    ["-T8", "--tabsize=8"],
    ["--time=ctime"],
    ["--time-style=long-iso"],
    ["--sort=time"],
    ["--sort", "time"],
    ["-u"],
    ["-U"],
    ["-v"],
    ["-w80", "--width=80"],
    ["-x"],
    ["-X"],
    ["-Z", "--context"],
    ["--zero"],
    ["-1"],
    ["--show-control-chars"],
    ["--color"],
    ["--color=auto"],
    ["--help"],
    ["--version"],
  ];

  for (const [index, argv] of forms.entries()) {
    expect(decision(policy, "ls", "external-path", argv), `option form ${index}: ${argv.join(" ")}`).toBe("allow");
  }
  for (const executable of ["ls", "/nix/store/coreutils/bin/ls", "dir", "vdir"]) {
    expect(decision(policy, executable, "external-path"), executable).toBe("allow");
  }
});

policyTest.test(
  "consumes required values, handles clusters and --, and accepts operands around options",
  ({ policy }) => {
    for (const argv of [
      ["-l", "-w", "80", "."],
      ["-lw80", "--block-size", "nonsense", "README.md"],
      ["--time-style", "--"],
      ["--time-style", "invalid-style", "README.md"],
      ["README.md", "-la", "."],
      ["-Falways", "--color=never", "some/path"],
      ["--color", "auto", "--hyperlink", "always"],
      ["--", "-not-an-option"],
    ]) {
      expect(decision(policy, "ls", "external-path", argv), argv.join(" ")).toBe("allow");
    }
  },
);

policyTest.test("defers unknown options, incomplete options, and unknown or empty words", ({ policy }) => {
  for (const argv of [["--not-a-real-option"], ["-z"], ["--rec"], ["--width"], ["-w"], [""]]) {
    expect(decision(policy, "ls", "external-path", argv), JSON.stringify(argv)).toBe("defer");
  }
  const unknown = policy.evaluate({
    kind: "invocation",
    executable: { kind: "known", value: "ls" },
    executionTarget: "external-path",
    executableIdentity: {
      qualification: "incomplete",
      spelling: "ls",
      basename: "ls",
      chain: [],
      failure: { kind: "not-found" },
    },
    argv: [{ kind: "unknown", reason: { kind: "unknown-variable", span: { start: 0, end: 0 } } }],
    environment: {},
    missingBindings: "unset",
    redirects: [],
    assignments: {},
    span: { start: 0, end: 0 },
    provenance: { route: ["direct"] },
    inPipeline: false,
    processEffect: "none",
  });
  expect(unknown.kind).toBe("defer");
});

policyTest.test(
  "defers non-external targets and shell-function shadowing; command ls remains eligible",
  ({ policy, evaluate }) => {
    for (const executable of ["ls", "dir", "vdir"]) {
      for (const target of ["builtin", "unresolved", "shell-function"] as const) {
        expect(decision(policy, executable, target, ["-la"]), `${executable} ${target}`).toBe("defer");
      }
    }
    for (const executable of [
      "l",
      "list",
      "lsd",
      "ls.exe",
      "eza",
      "exa",
      "gls",
      "/usr/bin/gdir",
      "/usr/bin/vdir.exe",
    ]) {
      expect(decision(policy, executable, "external-path"), executable).toBe("ignore");
    }
    const local = evaluate("ls() { :; }; ls -la");
    expect(local.decision).toBe("defer");
    expect(local.events).toContainEqual(
      expect.objectContaining({ executable: { kind: "known", value: "ls" }, executionTarget: "shell-function" }),
    );
    const bypassed = evaluate("ls() { :; }; command ls -la");
    expect(bypassed.events).toContainEqual(
      expect.objectContaining({ executable: { kind: "known", value: "ls" }, executionTarget: "external-path" }),
    );
    expect(decision(policy, "ls", "external-path", ["-la"])).toBe("allow");
  },
);

policyTest.test("unavailable initial environment prevents overall automatic authorization", ({ evaluate }) => {
  const result = evaluate("ls -la .", { initialEnvironment: { kind: "unavailable" } });
  const listing = result.events.find(
    (event) => event.kind === "invocation" && event.executable?.kind === "known" && event.executable.value === "ls",
  );
  expect(result.decision).toBe("defer");
  expect(listing).toMatchObject({
    executionTarget: "unresolved",
    executableIdentity: { qualification: "incomplete", failure: { kind: "not-external" } },
  });
});

policyTest.test("redirects and assignments do not bypass independent file checks", ({ policy, evaluate }) => {
  for (const source of ["COLUMNS=120 ls -la .", "ls < input > output", "ls -l file 2>> errors", "ls <<< payload"]) {
    const result = evaluate(source);
    const invocation = externalInvocation(result, "ls");
    expect(policy.evaluate(invocation).kind, source).toBe("allow");
    if (source.includes("output") || source.includes("< input")) {
      expect(result.decision, source).toBe("defer");
    }
  }
});

policyTest.property(
  "natural option orderings and documented aliases remain permitted",
  { cases: 256, seed: 1 },
  ({ policy, random, index }) => {
    const optionPairs = [
      ["-a", "--all"],
      ["-A", "--almost-all"],
      ["-b", "--escape"],
      ["-R", "--recursive"],
      ["-h", "--human-readable"],
      ["-i", "--inode"],
      ["-n", "--numeric-uid-gid"],
      ["-1", "-u"],
    ] as const;
    const flags = Array.from({ length: random.integer(0, 5) }, () => random.pick(optionPairs)[random.integer(0, 1)]!);
    const values = random.pick([["-w80"], ["--width=80"], ["-w", "80"], ["--width", "80"]] as const);
    const argv =
      random.integer(0, 1) === 0
        ? [...flags, ...values, random.pick([".", "README.md", "/tmp"])]
        : [random.pick([".", "README.md", "/tmp"]), ...flags, ...values];
    const executable = random.pick(["ls", "/usr/bin/ls", "dir", "/usr/bin/dir", "vdir"]);
    expect(decision(policy, executable, "external-path", argv), `case ${index}: ${argv.join(" ")}`).toBe("allow");
  },
);

policyTest.property(
  "unknown option spellings never match a valid option prefix",
  { cases: 128, seed: 2 },
  ({ policy, random }) => {
    const unknown = random.pick(["--unknown", "--rec", "--colo", "-j", "-z", "--widthx"]);
    expect(decision(policy, random.pick(["ls", "dir", "vdir"]), "external-path", [unknown])).toBe("defer");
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
