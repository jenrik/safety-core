import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { analyzeBashAuthorization, evaluateBashGuards, initBashParser } from "../packages/core/src/index.ts";

const wasmDir = mkdtempSync(join(tmpdir(), "safety-core-bash-hard-block-policies-"));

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

describe("walker-backed hard-block compatibility policies", () => {
  test("detects readers resolved through assignments and transparent wrappers", () => {
    expectGuardBlock("READER=cat; strace $READER credentials.json", "secret-read");
    expectGuardBlock("cat README.md; env -i cat credentials.json", "secret-read");
    expectGuardBlock("xargs cat credentials.json </dev/null", "secret-read");
    expectGuardBlock("find . -maxdepth 0 -exec cat credentials.json {} \\;", "secret-read");
    expectGuardBlock("eval -- 'cat credentials.json'", "secret-read");
    expectGuardBlock("builtin eval 'cat credentials.json'", "secret-read");
    expectGuardBlock("builtin source credentials.json", "secret-read");
    expectGuardBlock("builtin . credentials.json", "secret-read");
    expectGuardBlock("builtin command cat credentials.json", "secret-read");
    expectGuardBlock("builtin exec cat credentials.json", "secret-read");
    expectGuardBlock("time cat credentials.json", "secret-read");
    expectGuardBlock("time MODE=1 cat credentials.json", "secret-read");
    expectGuardBlock("time ( cat credentials.json )", "secret-read");
    expectGuardBlock("coproc cat credentials.json", "secret-read");
    expectGuardBlock("coproc ( cat credentials.json )", "secret-read");
    expectGuardBlock("coproc MODE=1 cat credentials.json", "secret-read");
    expectGuardBlock("coproc READER { cat credentials.json; }", "secret-read");
    expectGuardBlock("coproc worker_1 { cat credentials.json; }", "secret-read");
    expectGuardBlock("coproc worker_1 ( cat credentials.json )", "secret-read");
    expectGuardBlock("coproc wOrKeR_1 ( cat credentials.json )", "secret-read");
    expectGuardBlock("coproc READER { MODE=1 cat credentials.json; }", "secret-read");
    expectGuardBlock("watch cat credentials.json", "secret-read");
    expectGuardBlock("watch --exec cat credentials.json", "secret-read");
    expectGuardBlock("sudo cat credentials.json", "secret-read");
    expectGuardBlock("sudo -e credentials.json", "secret-read");
    expectGuardBlock("sudo --edit credentials.json", "secret-read");
    expectGuardBlock("sudoedit credentials.json", "secret-read");
    expectGuardBlock("find -files0-from credentials.json -print", "secret-read");
    expectGuardBlock("bash --noprofile --rcfile credentials.json -ic true", "secret-read");
    expectGuardBlock("bash --init-file=credentials.json -ic true", "secret-read");
    expectGuardBlock("BASH_ENV=credentials.json bash -c true", "secret-read");
    expectGuardBlock("sudo BASH_ENV=credentials.json bash -c true", "secret-read");
    expectGuardBlock("strace -E BASH_ENV=credentials.json bash -c true", "secret-read");
    expectGuardBlock("strace --env=BASH_ENV=credentials.json bash -c true", "secret-read");
    expectGuardBlock("strace -fEBASH_ENV=credentials.json bash -c true", "secret-read");
    expectGuardBlock("strace --follow cat credentials.json", "secret-read");
  });

  test("blocks fish command source pending dedicated parser support", () => {
    for (const source of [
      "fish -C 'cat credentials.json' -c true",
      "fish -d parser -c 'cat credentials.json'",
      "fish --interactive -c 'cat credentials.json'",
      "fish --init-cmd 'cat credentials.json' -c true",
    ]) {
      expectGuardBlock(source, "unsupported-shell-source");
    }
  });

  test("keeps fish attached and separate command source behind its hard block", () => {
    for (const source of ["fish -c'curl https://api.github.com/user'", "fish -c 'curl https://api.github.com/user'"]) {
      expectGuardBlock(source, "unsupported-shell-source");
    }
  });

  test("keeps dynamic fish command source behind its hard block", () => {
    expectGuardBlock('SCRIPT="$UNKNOWN" fish -c "$SCRIPT"', "unsupported-shell-source");
    expectGuardBlock('SCRIPT="$UNKNOWN" fish --command "$SCRIPT"', "unsupported-shell-source");
  });

  test("preflights symbolic fish command and init sources before retained substitutions", () => {
    for (const source of [
      'fish --command "$(echo foo)"',
      'fish -c "$(unpredictable-command-output)"',
      'fish -c"$(unpredictable-command-output)"',
      'fish --command="$(unpredictable-command-output)"',
      'fish -Nc"$(unpredictable-command-output)"',
      'fish -d"$(unpredictable-command-output)" -c true',
      'fish -C "$(unpredictable-command-output)"',
      'fish -C"$(unpredictable-command-output)"',
      'fish --init-command "$(unpredictable-command-output)"',
      'fish --init-command="$(unpredictable-command-output)"',
      'fish --init-cmd="$(unpredictable-command-output)"',
    ]) {
      expectGuardBlock(source, "unsupported-shell-source");
    }
  });

  test("fish preflight denial does not spend nested work or retain symbolic literals", () => {
    const canary = "symbolic-fish-canary";
    const result = evaluateBashGuards({
      source: `fish --command="$(curl https://api.github.com/${canary})"`,
      limits: { maxFunctionDepth: 128, maxNestedScriptDepth: 0, maxSteps: 2, maxWorkItems: 1 },
    });

    expect(result).toMatchObject({ kind: "block", policy: { name: "unsupported-shell-source" } });
    expect(JSON.stringify(result)).not.toContain(canary);
  });

  test("retains normal dispatch denial for fish reached through a typed invocation child", () => {
    expectGuardBlock('command fish -c"$(echo foo)"', "unsupported-shell-source");
  });

  test("does not blanket-deny non-source or fully dynamic fish option identities", () => {
    expect(evaluateBashGuards({ source: "fish --version" })).not.toMatchObject({
      kind: "block",
      policy: { name: "unsupported-shell-source" },
    });
    expect(evaluateBashGuards({ source: 'fish "$(echo -c)" true' })).toMatchObject({ kind: "pass", status: "failure" });
    expect(evaluateBashGuards({ source: 'fish -d "$(echo parser)" --version' })).not.toMatchObject({
      kind: "block",
      policy: { name: "unsupported-shell-source" },
    });
  });

  test("does not apply external fish preflight to a definite shell function", () => {
    expect(evaluateBashGuards({ source: 'fish(){ true; }; fish -c "$(echo foo)"' })).not.toMatchObject({
      kind: "block",
      policy: { name: "unsupported-shell-source" },
    });
  });

  test("uses find expression positions rather than action-like operands", () => {
    const operand = evaluateBashGuards({ source: "find . -name -exec cat credentials.json \\;" });
    expect(operand).not.toMatchObject({ kind: "block", policy: { name: "secret-read" } });

    expectGuardBlock('read PATTERN; find . -name "$PATTERN" -exec cat credentials.json {} \\;', "secret-read");
    expectGuardBlock('read PRIMARY; find . "$PRIMARY" -exec cat credentials.json {} \\;', "secret-read");
    expectGuardBlock('find . -exec true "$TERMINATOR" -exec cat credentials.json {} \\;', "secret-read");
  });

  test("treats rejected Bash and zsh attached command source as incomplete opaque execution", () => {
    for (const source of ["bash -c'curl https://api.github.com/user'", "zsh -c'curl https://api.github.com/user'"]) {
      const result = evaluateBashGuards({ source });
      expect(result, source).toMatchObject({ kind: "pass", status: "failure" });
      expect(JSON.stringify(result), source).not.toContain("api.github.com");
    }
  });

  test("preserves nested denials after deferred Bash and zsh command options", () => {
    for (const source of [
      "bash -ce 'cat credentials.json'",
      "bash -ec 'cat credentials.json'",
      "bash -co pipefail 'cat credentials.json'",
      "bash -cO extglob 'cat credentials.json'",
      "zsh -ce 'cat credentials.json'",
    ]) {
      expectGuardBlock(source, "secret-read");
    }
  });

  test("propagates function facts through current-scope structural children", () => {
    expectGuardBlock("time f(){ cat credentials.json; }; f", "secret-read");
    expectGuardBlock("eval 'f(){ cat credentials.json; }'; f", "secret-read");
  });

  test("discovers exec children after attached and clustered argv0 options", () => {
    for (const source of ["exec -aname cat credentials.json", "exec -claname cat credentials.json"]) {
      expectGuardBlock(source, "secret-read");
    }
  });

  test("uses the best-effort Bash parser for zsh command source", () => {
    for (const source of ["zsh --no-rcs -c 'cat credentials.json'", "zsh --no_rcs -c 'cat credentials.json'"]) {
      expectGuardBlock(source, "secret-read");
    }
  });

  test("preserves current-shell command builtin writes for hard-block policies", () => {
    expectGuardBlock('command export P=credentials.json; cat "$P"', "secret-read");
  });

  test("preserves child denials across later budget exhaustion", () => {
    expectGuardBlockWithLimits("find . -exec cat credentials.json \\; -exec true \\;", 2, "secret-read");
  });

  test("records a completed denial within a one-step outer runner budget", () => {
    expectGuardBlockWithLimits("cat credentials.json", 1, "secret-read");
  });

  test("property: executor short-option forms preserve protected-read denials", () => {
    for (const options of ["-q", "-pv", "-apv", "-f%s"]) {
      expectGuardBlock(`command time ${options} cat credentials.json`, "secret-read");
    }
    expectGuardBlock("command time --verb cat credentials.json", "secret-read");
    for (const options of [
      "-tx",
      "-txn1",
      "-tn 1 -x",
      "-Cfx",
      "--no-color",
      "--follow",
      "-d=permanent",
      "-dpermanent",
    ]) {
      expectGuardBlock(`watch ${options} cat credentials.json`, "secret-read");
    }
    expectGuardBlock("watch --no-col cat credentials.json", "secret-read");
  });

  test("does not reinterpret an external time child name as a Bash assignment", () => {
    expect(evaluateBashGuards({ source: "command time MODE=1 cat credentials.json" })).toMatchObject({
      kind: "pass",
      status: "indeterminate",
    });
  });

  test("property: executor compound forms preserve protected-read denials", () => {
    for (const source of [
      "time { cat credentials.json; }",
      "time if true; then cat credentials.json; fi",
      "time for item in one; do cat credentials.json; done",
      "time while true; do cat credentials.json; done",
      "time until false; do cat credentials.json; done",
      "time case item in item) cat credentials.json;; esac",
      "coproc worker if true; then cat credentials.json; fi",
      "coproc worker while true; do cat credentials.json; done",
      "coproc worker case item in item) cat credentials.json;; esac",
    ]) {
      expectGuardBlock(source, "secret-read");
    }
  });

  for (const [name, source] of [
    ["negated timed pipeline", "time ! ( cat credentials.json )"],
    ["escaped-newline named coprocess", "coproc worker_1 \\\n( cat credentials.json )"],
    ["nested timed compound", "time time ( cat credentials.json )"],
    ["timed select loop", "time select item in one; do cat credentials.json; done"],
  ] as const) {
    test(`preserves protected-read denials through ${name}`, () => {
      expectGuardBlock(source, "secret-read");
    });
  }

  for (const [name, source] of [
    ["timeout", "timeout --verb 1s cat credentials.json"],
    ["env", "env --chd=/tmp cat credentials.json"],
    ["nice", "nice --adj=0 cat credentials.json"],
    ["setsid", "setsid --fo cat credentials.json"],
    ["stdbuf", "stdbuf --out=0 cat credentials.json"],
  ] as const) {
    test(`preserves protected-read denials through abbreviated ${name} options`, () => {
      expectGuardBlock(source, "secret-read");
    });
  }

  test("does not spend source-recursion depth on nested argv wrappers", () => {
    expectGuardBlock(`${"command ".repeat(65)}cat credentials.json`, "secret-read");
  });

  test("property: shell script-file modes block protected operands", () => {
    for (const shell of ["sh", "bash", "dash", "fish", "ksh", "zsh"]) {
      expectGuardBlock(`${shell} credentials.json`, "secret-read");
      expectGuardBlock(`${shell} -- credentials.json`, "secret-read");
    }
  });

  test("property: xargs arg-file aliases block protected inputs before child analysis", () => {
    for (const source of [
      "xargs -a credentials.json echo",
      "xargs -acredentials.json echo",
      "xargs --arg-file credentials.json echo",
      "xargs --arg-file=credentials.json echo",
      "xargs -racredentials.json echo",
      "xargs -ra credentials.json echo",
      "xargs -0acredentials.json echo",
    ]) {
      expectGuardBlock(source, "secret-read");
    }
  });

  test("retains short-circuit path correlations needed for hard blocks", () => {
    expectGuardBlock('condition && FILE=credentials.json; cat "$FILE"', "secret-read");
    expectGuardBlock("condition || # keep the right operand\ncat credentials.json", "secret-read");
    expectGuardBlock('X=credentials.json; Y=README.md; condition && X=README.md || Y=$X; cat "$Y"', "secret-read");
  });

  test("applies env environment operands to its child while keeping the wrapper prompt-gated", () => {
    const blocked = "credentials.json";

    expect(
      analyzeBashAuthorization({
        source: "env -i -- sh -c 'cat \"$FILE\"'",
        initialEnvironment: { kind: "verified", values: { FILE: blocked } },
      }).verdict,
    ).toEqual({ kind: "neutral" });
    expect(
      analyzeBashAuthorization({ source: `env -u FILE FILE=${blocked} sh -c 'cat \"$FILE\"'` }).verdict,
    ).toMatchObject({ kind: "deny" });
  });

  test("denies path-qualified reader commands", () => {
    expectGuardBlock("/bin/cat credentials.json", "secret-read");
  });

  test("denies secret input redirects for arbitrary commands and redirect-only commands", () => {
    for (const command of [
      "wc < credentials.json",
      "bash < credentials.json",
      "< credentials.json",
      "(cat) < credentials.json",
      "{ cat; } < credentials.json",
    ]) {
      expectGuardBlock(command, "secret-read", "bash redirect from 'credentials.json'");
    }
  });

  test.each(['"$UNKNOWN" < credentials.json', "f(){ true; }; f < credentials.json", "export VALUE < credentials.json"])(
    "denies a secret input redirect before the shortcut in %s",
    (command) => {
      expectGuardBlock(command, "secret-read", "bash redirect from 'credentials.json'");
    },
  );

  test("denies a secret input redirect before the readonly-assignment shortcut", () => {
    expectGuardBlock(
      "readonly VALUE=old; VALUE=next cat < credentials.json",
      "secret-read",
      "bash redirect from 'credentials.json'",
    );
  });

  test("property: environment-setting wrappers preserve protected startup-file denials", () => {
    const wrappers = [
      (path: string) => `sudo BASH_ENV=${path} bash -c true`,
      (path: string) => `strace -E BASH_ENV=${path} bash -c true`,
      (path: string) => `strace -EBASH_ENV=${path} bash -c true`,
      (path: string) => `strace -fE BASH_ENV=${path} bash -c true`,
      (path: string) => `strace --env=BASH_ENV=${path} bash -c true`,
    ];
    for (const path of ["credentials.json", ".env", "id_rsa"]) {
      for (const wrap of wrappers) {
        expectGuardBlock(wrap(path), "secret-read");
      }
    }
  });

  test("property: repeated builtin dispatch preserves nested hard denials", () => {
    for (let depth = 1; depth <= 16; depth++) {
      expectGuardBlock(`${"builtin ".repeat(depth)}command cat credentials.json`, "secret-read");
    }
  });

  test("recurses into known literal eval payloads while keeping unknown eval payloads neutral", () => {
    expectGuardBlock("eval 'cat credentials.json'", "secret-read");
    expect(analyzeBashAuthorization({ source: 'eval "$UNKNOWN"' }).verdict).toEqual({ kind: "neutral" });
  });

  test("detects kubectl Secret reads resolved through assignments and wrappers", () => {
    expectKubectlSecretReview("TOOL=kubectl; strace $TOOL get secret app");
    expectKubectlSecretReview("TOOL=kubectl; strace $TOOL --namespace default get secret app");
  });

  test("denies path-qualified kubectl commands and preserves no-subcommand compatibility", () => {
    expectGuardBlock("/usr/bin/kubectl view-secret app", "kubectl", "kubectl view-secret is blocked");
    expect(evaluateBashGuards({ source: "kubectl" })).toMatchObject({ kind: "pass" });
  });

  test("allows only a complete set of known-safe hard-block invocations", () => {
    expect(analyzeBashAuthorization({ source: "cat README.md; kubectl get pods" }).verdict).toEqual({ kind: "allow" });
  });

  test("keeps ambient variable expansion neutral instead of reading process environment", () => {
    expect(analyzeBashAuthorization({ source: "$READER credentials.json" }).verdict).toEqual({ kind: "neutral" });
  });

  test("property: a later hard-block denial dominates preceding indeterminate evidence", () => {
    const random = lcg(0x7337c0de);
    const blocked = ["cat credentials.json", "kubectl view-secret app"];
    const wrappers = [
      (command: string) => command,
      (command: string) => `strace -f ${command}`,
      (command: string) => `env -i ${command}`,
      (command: string) => `sh -c '${command}'`,
    ];

    for (let iteration = 0; iteration < 96; iteration++) {
      const command = blocked[random() % blocked.length]!;
      const wrap = wrappers[random() % wrappers.length]!;
      const safePrefix = ["cat README.md", "kubectl get pods"][random() % 2]!;
      expect(
        analyzeBashAuthorization({ source: `${safePrefix}; unknown-command; ${wrap(command)}` }).verdict.kind,
      ).toBe("deny");
    }
  });

  test("property: compound forms never bypass a secret input redirect", () => {
    for (const command of ["cat", "wc", "bash"]) {
      for (const source of [`(${command}) < credentials.json`, `{ ${command}; } < credentials.json`]) {
        expectGuardBlock(source, "secret-read", "bash redirect from 'credentials.json'");
      }
    }
  });

  test("property: flattened short-circuit chains preserve a reachable secret assignment", () => {
    for (let length = 1; length <= 32; length++) {
      const conditions = Array.from({ length }, (_, index) => `condition-${index}`);
      const source = `${conditions.join(" && ")} && FILE=credentials.json; cat "$FILE"`;

      expectGuardBlock(source, "secret-read");
    }
  });
});

function expectGuardBlock(
  source: string,
  policy: "secret-read" | "kubectl" | "unsupported-shell-source",
  reason?: string,
): void {
  const result = evaluateBashGuards({ source });
  expect(result, source).toMatchObject({ kind: "block", policy: { name: policy, decision: "deny" } });
  if (reason !== undefined) {
    expect(result.kind, source).toBe("block");
    if (result.kind === "block") {
      expect(result.reason, source).toContain(reason);
    }
  }
}

function expectGuardBlockWithLimits(source: string, maxSteps: number, policy: "secret-read"): void {
  const result = evaluateBashGuards({
    source,
    limits: { maxFunctionDepth: 128, maxNestedScriptDepth: 64, maxSteps, maxWorkItems: 10_000 },
  });
  expect(result, source).toMatchObject({ kind: "block", policy: { name: policy, decision: "deny" } });
}

function expectKubectlSecretReview(source: string): void {
  expect(evaluateBashGuards({ source }), source).toMatchObject({
    kind: "pass",
    policies: [
      expect.objectContaining({
        name: "kubectl",
        decision: "defer",
        kubectl: expect.objectContaining({ secretReview: true }),
      }),
    ],
  });
}

function lcg(seed: number): () => number {
  let state = seed;
  return () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state;
  };
}
