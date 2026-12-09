import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import type { ResolvedWord } from "../packages/core/src/bash/expand.ts";
import { type CompiledPolicyProgram, compilePolicyDocument } from "../packages/core/src/policy/dsl/compile.ts";
import { createDslPolicy } from "../packages/core/src/policy/dsl/evaluate.ts";
import { validatePolicyDocument } from "../packages/core/src/policy/dsl/validate.ts";
import { evaluatePolicyEvents } from "../packages/core/src/policy/evaluate.ts";
import { renderExplainTrace } from "../packages/core/src/policy/trace.ts";
import type { InvocationView, ValidatedBashPolicy } from "../packages/core/src/policy/types.ts";

const source = "/policy/example.policy.json";

function event(argv: readonly ResolvedWord[]): InvocationView {
  return {
    kind: "invocation",
    executable: { kind: "known", value: "tool" },
    executionTarget: "external-path",
    executableIdentity: {
      qualification: "incomplete",
      spelling: "tool",
      basename: "tool",
      chain: [],
      failure: { kind: "not-found" },
    },
    argv,
    environment: {},
    missingBindings: "unset",
    redirects: [],
    assignments: {},
    span: { start: 0, end: 0 },
    provenance: { route: ["direct"] },
    inPipeline: false,
    processEffect: "none",
  };
}

function policy(document: Record<string, unknown>) {
  return createDslPolicy(compilePolicyDocument(validatePolicyDocument(document)), source);
}

function loadPolicyDocument(name: string): Record<string, any> {
  return JSON.parse(readFileSync(new URL(`../policies/dsl/${name}.policy.json`, import.meta.url), "utf8"));
}

const base = (): Record<string, any> => ({
  language: "safety-core/bash-policy-v1",
  layer: "permission",
  select: [{ kind: "invocation" }],
  registers: {
    seen: { type: "bool", initial: false },
    value: { type: "inputRef", initial: null },
    count: { type: "count", max: 8, initial: 0 },
  },
  options: {
    output: {
      names: ["-o", "--output"],
      value: "required",
      forms: ["separate", "attachedShort", "equalsLong", "cluster"],
      availableIn: "*",
      set: { value: { ref: "option.value" }, count: 1 },
    },
    verbose: { names: ["-v"], value: "absent", forms: [], availableIn: "*", set: { seen: true, count: 2 } },
  },
  start: "command",
  states: {
    command: {
      cases: [
        {
          when: { call: "equals", args: [{ ref: "word" }, "run"] },
          action: { consume: "word", next: "tail", set: { seen: true, count: 3 } },
        },
        { when: true, action: { decision: "deny", reason: ["unknown ", { ref: "word" }] } },
      ],
      default: { decision: "ignore" },
      end: { decision: "ignore" },
    },
    tail: {
      cases: [{ when: { ref: "seen" }, action: { consume: "word", next: "tail", set: { count: { ref: "count" } } } }],
      default: { decision: "deny", reason: ["unexpected ", { ref: "word" }] },
      end: { decision: "allow", reason: ["output=", { ref: "value" }], audit: { count: { ref: "count" } } },
    },
  },
});

describe("DCRM evaluation", () => {
  test("executionTargetIs checks resolved Bash lookup independently of spelling and provenance", () => {
    const document = base();
    document.states.command.cases = [
      {
        when: { call: "executionTargetIs", args: ["external-path"] },
        action: { decision: "allow", reason: ["external target"] },
      },
    ];
    const candidate = policy(document);
    for (const target of ["builtin", "shell-function", "external-path", "unresolved"] as const) {
      const decision = candidate.evaluate({
        ...event([]),
        executionTarget: target,
        provenance: { route: ["direct", "transparent-wrapper"] },
      });
      expect(decision.kind, target).toBe(target === "external-path" ? "allow" : "ignore");
    }
  });

  test("longOptionPrefixesAny does not match the end-of-options marker", () => {
    const document = base();
    document.options = {};
    document.states.command.cases = [
      {
        when: {
          call: "longOptionPrefixesAny",
          args: [{ ref: "word" }, ["--ext-diff", "--no-index", "--open-files-in-pager", "--output", "--textconv"]],
        },
        action: { decision: "allow", reason: ["unsafe option"] },
      },
    ];
    document.states.command.default = { decision: "deny", reason: ["not an unsafe option"] };

    expect(policy(document).evaluate(event([{ kind: "known", value: "--" }])).kind).toBe("deny");
  });

  test("property: every prefix of audited long options still matches, except the bare marker", () => {
    const options = ["--ext-diff", "--no-index", "--open-files-in-pager", "--output", "--textconv"];
    const document = base();
    document.options = {};
    document.states.command.cases = [
      {
        when: { call: "longOptionPrefixesAny", args: [{ ref: "word" }, options] },
        action: { decision: "allow", reason: ["option prefix"] },
      },
    ];
    document.states.command.default = { decision: "deny", reason: ["not an option prefix"] };
    const candidate = policy(document);

    expect(candidate.evaluate(event([{ kind: "known", value: "--" }])).kind).toBe("deny");
    for (const option of options) {
      for (let length = 3; length <= option.length; length++) {
        const prefix = option.slice(0, length);
        expect(candidate.evaluate(event([{ kind: "known", value: prefix }])).kind, prefix).toBe("allow");
      }
    }
  });

  test("property: the generic Git DSL allows multiple pathspecs after `--`", () => {
    const gitPolicy = policy(loadPolicyDocument("generic-read-only"));
    const invokeGit = (args: readonly string[]) =>
      gitPolicy.evaluate({
        ...event(args.map((value) => ({ kind: "known" as const, value }))),
        executable: { kind: "known", value: "git" },
        executableIdentity: {
          qualification: "incomplete",
          spelling: "git",
          basename: "git",
          chain: [],
          failure: { kind: "not-found" },
        },
        environment: {
          __SAFETY_CORE_BASH_FUNCTIONS_CAPTURED: { kind: "known", value: "__SAFETY_CORE_PRESENT" },
        },
      });

    for (let count = 2; count <= 16; count++) {
      const pathspecs = Array.from({ length: count }, (_, index) => `src/file-${index}.ts`);
      expect(invokeGit(["log", "--oneline", "HEAD", "--", ...pathspecs]).kind, pathspecs.join(" ")).toBe("allow");
    }
    expect(invokeGit(["log", "--oneline", "HEAD", "--", "--output", "--no-index"]).kind).toBe("allow");
    expect(invokeGit(["log", "--output=patch", "HEAD", "--", "src/a.ts", "src/b.ts"]).kind).toBe("defer");
  });

  test("preserves an environment-independent executable selector", () => {
    const document = base();
    document.select = [
      {
        executable: { projection: "basename", equals: "tool" },
        environmentIndependent: true,
      },
    ];
    document.states.command.cases = [{ when: true, action: { decision: "allow", reason: ["allowed"] } }];

    expect(policy(document).select).toEqual([
      { kind: "executable-basename", value: "tool", environmentIndependent: true },
    ]);
  });

  test("permission policies that allow without a proven external path opt into environment independence", () => {
    const independent = [
      "command-discovery",
      "containers/strict-cosign",
      "containers/strict-crane",
      "containers/strict-docker",
      "containers/strict-podman-compose",
      "containers/strict-podman",
      "containers/strict-skopeo",
      "env-command",
      "generic-read-only",
      "github/gh-api",
      "jfrog/jf-rt-ping-read-only",
      "jfrog/strict-jf",
      "jfrog/strict-jfrog",
      "kubernetes/helm-read-only",
      "kubernetes/strict-argocd",
      "kubernetes/strict-kubectl",
      "kubernetes/strict-oc",
      "nix/nix-prefetch-url",
      "nix/strict-nix-env",
      "nix/strict-nix-store",
      "nix/strict-nix",
      "strict-npm",
      "strict-pip",
      "strict-tofu",
      "strict-uv",
      "strict-yarn",
    ];
    const provenTargetScoped = ["cat", "find", "tee", "timeout", "bash/bash-status", "bash/bash-test"];

    for (const name of independent) {
      const selectors = loadPolicyDocument(name).select;
      expect(selectors.length, name).toBeGreaterThan(0);
      for (const selector of selectors) {
        expect(selector, `${name} selector`).toMatchObject({ environmentIndependent: true });
      }
    }
    for (const name of provenTargetScoped) {
      for (const selector of loadPolicyDocument(name).select) {
        expect(selector.environmentIndependent ?? false, `${name} selector`).toBe(false);
      }
    }
  });

  test("a real environment-independent policy covers an unresolved invocation and defers without the flag", () => {
    const independent = policy(loadPolicyDocument("command-discovery")) as unknown as ValidatedBashPolicy;
    const unresolved: InvocationView = {
      ...event([
        { kind: "known", value: "-v" },
        { kind: "known", value: "helm" },
      ]),
      executable: { kind: "known", value: "command" },
      executionTarget: "unresolved",
      executableIdentity: {
        qualification: "incomplete",
        spelling: "command",
        basename: "command",
        chain: [],
        failure: { kind: "not-external" },
      },
      environment: { __SAFETY_CORE_BASH_FUNCTIONS_CAPTURED: { kind: "known" as const, value: "true" } },
      missingBindings: "unknown",
    };

    expect(evaluatePolicyEvents([unresolved], [independent], { complete: true }).decision).toBe("allow");
    expect(
      evaluatePolicyEvents([{ ...unresolved, executionTarget: "shell-function" }], [independent], { complete: true })
        .decision,
    ).toBe("defer");

    const stripped = loadPolicyDocument("command-discovery");
    for (const selector of stripped.select) {
      delete selector.environmentIndependent;
    }
    const ordinary = policy(stripped) as unknown as ValidatedBashPolicy;
    expect(evaluatePolicyEvents([unresolved], [ordinary], { complete: true }).decision).toBe("defer");
  });
  test("honors first-match order, guards against pre-state, and applies updates simultaneously", () => {
    const document = base();
    document.states.command.cases.unshift({
      when: true,
      action: { consume: "word", next: "tail", set: { seen: true, count: 1 } },
    });
    const decision = policy(document).evaluate(event([{ kind: "known", value: "run" }]));
    expect(decision).toMatchObject({
      kind: "allow",
      reason: [
        { kind: "literal", value: "output=" },
        { kind: "value", value: null },
      ],
      audit: { count: 1 },
    });
  });

  test("evaluates nested all, any, and not conditions over event and argv references", () => {
    const document = base();
    document.options = {};
    document.states.command.cases = [
      {
        when: {
          all: [
            { not: { any: [{ call: "redirectHasInputPath", args: ["credentials.json"] }] } },
            { call: "inStringSet", args: [{ ref: "event.executable" }, ["tool"]] },
            { any: [{ call: "equals", args: [{ ref: "word" }, "credentials.json"] }] },
          ],
        },
        action: { decision: "deny", reason: ["protected input"] },
      },
    ];
    document.states.command.default = { decision: "ignore" };

    expect(policy(document).evaluate(event([{ kind: "known", value: "credentials.json" }]))).toMatchObject({
      kind: "deny",
    });
  });

  test("consumes required values in separate, attached, equals, and cluster forms", () => {
    for (const [argv, expected] of [
      [["run", "-o", "one"], "one"],
      [["run", "-otwo"], "two"],
      [["run", "--output=three"], "three"],
      [["run", "-vofour"], "four"],
    ] as const) {
      const decision = policy(base()).evaluate(event(argv.map((value) => ({ kind: "known" as const, value }))));
      expect(decision, argv.join(" ")).toMatchObject({
        kind: "allow",
        reason: [
          { kind: "literal", value: "output=" },
          { kind: "value", value: expected },
        ],
      });
    }
  });

  test("distinguishes missing required values, optional absent values, unknown input, duplicates, conflicts, and ordinary -- argv", () => {
    const required = policy(base());
    expect(
      required.evaluate(
        event([
          { kind: "known", value: "run" },
          { kind: "known", value: "-o" },
        ]),
      ),
    ).toMatchObject({ kind: "deny" });
    expect(required.evaluate(event([unknownWord()]))).toMatchObject({
      kind: "deny",
    });
    expect(
      required.evaluate(
        event([
          { kind: "known", value: "run" },
          { kind: "known", value: "--" },
          { kind: "known", value: "-o=value" },
        ]),
      ),
    ).toMatchObject({ kind: "allow" });
    expect(
      required.evaluate(
        event([
          { kind: "known", value: "run" },
          { kind: "known", value: "-o" },
          { kind: "known", value: "first" },
          { kind: "known", value: "--output=second" },
        ]),
      ),
    ).toMatchObject({
      kind: "allow",
      reason: [
        { kind: "literal", value: "output=" },
        { kind: "value", value: "second" },
      ],
    });

    const optional = base();
    optional.options.output.value = "optional";
    expect(
      policy(optional).evaluate(
        event([
          { kind: "known", value: "run" },
          { kind: "known", value: "-o" },
          { kind: "known", value: "-v" },
        ]),
      ),
    ).toMatchObject({
      kind: "allow",
      reason: [
        { kind: "literal", value: "output=" },
        { kind: "value", value: null },
      ],
    });

    const conflict = base();
    conflict.states.tail.cases = [
      { when: { ref: "seen" }, action: { decision: "deny", reason: ["conflicting operand"] } },
    ];
    expect(
      policy(conflict).evaluate(
        event([
          { kind: "known", value: "run" },
          { kind: "known", value: "-v" },
          { kind: "known", value: "operand" },
        ]),
      ),
    ).toMatchObject({ kind: "deny" });
  });

  test("keeps -- as an ordinary argv word while later options retain their declared forms", () => {
    const restricted = base();
    restricted.options.output.forms = ["separate"];
    for (const spelling of ["--output=value", "-ovalue"]) {
      expect(
        policy(restricted).evaluate(
          event([
            { kind: "known", value: "run" },
            { kind: "known", value: spelling },
          ]),
        ),
        spelling,
      ).toMatchObject({ kind: "deny" });
    }
    expect(
      policy(restricted).evaluate(
        event([
          { kind: "known", value: "run" },
          { kind: "known", value: "--" },
          { kind: "known", value: "-o" },
          { kind: "known", value: "--output" },
        ]),
      ),
    ).toMatchObject({
      kind: "allow",
      reason: [
        { kind: "literal", value: "output=" },
        { kind: "value", value: "--output" },
      ],
    });
  });

  test("unknown builtin operands select a deterministic terminal instead of coercing a Symbol", () => {
    const document = base();
    document.states.command.cases = [
      {
        when: { call: "boundedIntAtMost", args: [{ call: "parseBoundedInt", args: [{ ref: "word" }, 3] }, 3] },
        action: { decision: "allow", reason: ["known bounded count"] },
      },
    ];
    document.states.command.default = { decision: "deny", reason: ["unknown count"] };
    expect(policy(document).evaluate(event([unknownWord()]))).toMatchObject({
      kind: "deny",
    });
  });

  test("environment value equality preserves unknown and proven-unset behavior under negation", () => {
    const condition = {
      call: "environmentValueEquals",
      args: [{ call: "environmentLookup", args: ["REQUIRED"] }, "expected"],
    };
    const positive = policy(environmentConditionPolicy(condition));
    const negated = policy(environmentConditionPolicy({ not: condition }));
    const cases = [
      ["known equal", { REQUIRED: { kind: "known" as const, value: "expected" } }, "unset", "allow", "defer"],
      ["known unequal", { REQUIRED: { kind: "known" as const, value: "other" } }, "unset", "defer", "allow"],
      ["unknown", { REQUIRED: { kind: "unknown" as const, reason: { kind: "expansion" } } }, "unset", "defer", "defer"],
      ["proven unset", {}, "unset", "defer", "allow"],
    ] as const;

    for (const [name, environment, missingBindings, positiveDecision, negatedDecision] of cases) {
      const input = { ...event([]), environment, missingBindings };
      expect(positive.evaluate(input).kind, `${name} positive`).toBe(positiveDecision);
      expect(negated.evaluate(input).kind, `${name} negated`).toBe(negatedDecision);
    }
  });

  test("environment origin predicates distinguish inherited harness values from script assignments", () => {
    const inherited = policy(
      environmentConditionPolicy({ call: "environmentOriginIs", args: ["REQUIRED", "inherited"] }),
    );
    const script = policy(environmentConditionPolicy({ call: "environmentOriginIs", args: ["REQUIRED", "script"] }));
    const safe = policy(environmentConditionPolicy({ not: { call: "environmentAnyUnsafe", args: [["REQUIRED"]] } }));
    const known = { kind: "known" as const, value: "value" };
    const cases = [
      [
        "inherited nonempty",
        { environment: { REQUIRED: known }, environmentOrigin: { REQUIRED: "inherited" as const } },
        "allow",
        "defer",
        "allow",
      ],
      [
        "script nonempty",
        { environment: { REQUIRED: known }, environmentOrigin: { REQUIRED: "script" as const } },
        "defer",
        "allow",
        "defer",
      ],
      [
        "script empty",
        {
          environment: { REQUIRED: { kind: "known" as const, value: "" } },
          environmentOrigin: { REQUIRED: "script" as const },
        },
        "defer",
        "allow",
        "allow",
      ],
      [
        "unknown value",
        {
          environment: { REQUIRED: { kind: "unknown" as const, reason: { kind: "expansion" } } },
          environmentOrigin: { REQUIRED: "inherited" as const },
        },
        "defer",
        "defer",
        "defer",
      ],
      ["missing provenance", { environment: { REQUIRED: known } }, "defer", "defer", "defer"],
      ["proven unset", { environment: {}, missingBindings: "unset" }, "defer", "defer", "allow"],
    ] as const;

    for (const [name, overrides, inheritedDecision, scriptDecision, safeDecision] of cases) {
      const input = { ...event([]), ...overrides };
      expect(inherited.evaluate(input).kind, `${name} inherited`).toBe(inheritedDecision);
      expect(script.evaluate(input).kind, `${name} script`).toBe(scriptDecision);
      expect(safe.evaluate(input).kind, `${name} safe`).toBe(safeDecision);
    }
  });

  test("property: environmentAnyUnsafe is true only for unknown or non-empty script values", () => {
    const safe = policy(environmentConditionPolicy({ not: { call: "environmentAnyUnsafe", args: [["REQUIRED"]] } }));
    for (let index = 0; index < 256; index++) {
      const value = `value-${index}`;
      for (const [origin, expected] of [
        ["inherited", "allow"],
        ["script", "defer"],
      ] as const) {
        const input = {
          ...event([]),
          environment: { REQUIRED: { kind: "known" as const, value } },
          environmentOrigin: { REQUIRED: origin as "inherited" | "script" },
        };
        expect(safe.evaluate(input).kind, `${origin} seed ${index}`).toBe(expected);
      }
      expect(
        safe.evaluate({
          ...event([]),
          environment: { REQUIRED: { kind: "unknown" as const, reason: { kind: "expansion" } } },
          environmentOrigin: { REQUIRED: "inherited" },
        }).kind,
        `unknown seed ${index}`,
      ).toBe("defer");
    }
  });

  test("property: environment value equality complements only known bindings", () => {
    const condition = {
      call: "environmentValueEquals",
      args: [{ call: "environmentLookup", args: ["REQUIRED"] }, "expected"],
    };
    const positive = policy(environmentConditionPolicy(condition));
    const negated = policy(environmentConditionPolicy({ not: condition }));
    const random = lcg(0x4d595df4);

    for (let index = 0; index < 128; index++) {
      const value = `value-${random()}`;
      for (const [binding, positiveDecision, negatedDecision] of [
        [{ kind: "known" as const, value: "expected" }, "allow", "defer"],
        [{ kind: "known" as const, value }, "defer", "allow"],
      ] as const) {
        const input = { ...event([]), environment: { REQUIRED: binding } };
        expect(positive.evaluate(input).kind, `seed ${index} positive ${binding.value}`).toBe(positiveDecision);
        expect(negated.evaluate(input).kind, `seed ${index} negated ${binding.value}`).toBe(negatedDecision);
      }
    }
  });

  test("defensively treats an invalid manually supplied regex program as an unmatched guard", () => {
    const document = base();
    document.options = {};
    document.states.command.cases = [
      {
        when: { call: "linearRegex", args: [{ ref: "word" }, "safe"] },
        action: { decision: "allow", reason: ["matched"] },
      },
    ];
    document.states.command.default = { decision: "deny", reason: ["unmatched"] };
    const compiled = compilePolicyDocument(validatePolicyDocument(document));
    const command = compiled.states.command;
    if (!command) {
      throw new Error("Expected command state");
    }
    const forced: CompiledPolicyProgram = {
      ...compiled,
      states: {
        ...compiled.states,
        command: {
          ...command,
          cases: [{ ...command.cases[0]!, when: { call: "linearRegex", args: [{ ref: "word" }, "[z-a]"] } }],
        },
      },
    };
    expect(createDslPolicy(forced, source).evaluate(event([{ kind: "known", value: "value" }]))).toMatchObject({
      kind: "deny",
    });
  });

  test("caches folds and records machine-step provenance", () => {
    const document = base();
    document.folds = {
      hasRun: { collection: "argv", operation: "any", when: { call: "equals", args: [{ ref: "fold.item" }, "run"] } },
    };
    document.states.command.cases[0].action.fold = ["hasRun"];
    const candidate = policy(document);
    const result = candidate.evaluateWithTrace(event([{ kind: "known", value: "run" }]));
    expect(result.steps[0]).toMatchObject({ state: "command", source: "$.states.command.cases[0]" });
    expect(
      result.steps.some((step: { readonly folds: readonly string[] }) => step.folds.includes("hasRun")),
    ).toBeTrue();
  });

  test("evaluates terminal folds over input redirects with ordinary path expressions", () => {
    const document = base();
    document.options = {};
    document.folds = {
      protectedInput: {
        collection: "redirects",
        operation: "any",
        when: {
          call: "anySafeGlob",
          args: [
            { call: "asciiLower", args: [{ call: "basename", args: [{ ref: "fold.item" }] }] },
            ["*.env", "secrets.json", "id_rsa*"],
          ],
        },
      },
    };
    document.states.command.cases = [
      {
        when: { ref: "fold.protectedInput" },
        action: { decision: "deny", fold: ["protectedInput"], reason: ["protected redirect"] },
      },
    ];
    document.states.command.default = { decision: "ignore" };

    const input = {
      ...event([]),
      redirects: [{ kind: "input" as const, target: { kind: "known" as const, value: ".ENV" } }],
    };
    expect(policy(document).evaluate(input)).toMatchObject({ kind: "deny" });
  });

  test("matches fallback domain tokens at ASCII hostname boundaries", () => {
    const document = base();
    document.options = {};
    document.states.command.cases = [
      {
        when: { call: "domainToken", args: [{ ref: "word" }, "api.github.com"] },
        action: { decision: "deny", reason: ["blocked domain"] },
      },
    ];
    document.states.command.default = { decision: "ignore" };

    const candidate = policy(document);
    for (const value of ["api.github.com", "--url=https://API.GITHUB.COM/user", "(api.github.com)"]) {
      expect(candidate.evaluate(event([{ kind: "known", value }]))).toMatchObject({ kind: "deny" });
    }
    for (const value of ["notapi.github.com", "api.github.com.example", "api.github.com-"]) {
      expect(candidate.evaluate(event([{ kind: "known", value }]))).toMatchObject({ kind: "ignore" });
    }
  });

  test("attaches DSL steps to JSON and human explain traces", () => {
    const candidate = policy(base());
    const input = event([{ kind: "known", value: "run" }]);
    const evaluation = evaluatePolicyEvents([input], [candidate as unknown as ValidatedBashPolicy], { complete: true });
    const trace = {
      version: 1 as const,
      decision: evaluation.decision,
      analysis: { complete: true },
      sources: [{ canonicalPath: source, sha256: "a".repeat(64) }],
      events: [input],
      decisions: evaluation.traces,
    };
    expect(evaluation.traces[0]?.dslSteps).toHaveLength(2);
    expect(renderExplainTrace(trace, false)).toContain("transition $.states.command.cases[0] state=command argv=0");
    expect(JSON.parse(renderExplainTrace(trace, true)).decisions[0].dslSteps[0]).toMatchObject({
      source: "$.states.command.cases[0]",
    });
  });

  test("retains original nested fragment pointers at every shared expansion site", () => {
    const document = base();
    document.fragments = {
      leaf: { cases: [{ when: true, action: { consume: "word", next: "tail" } }] },
      firstParent: { uses: ["leaf"], cases: [] },
      secondParent: { uses: ["leaf"], cases: [] },
    };
    document.states.command.fragments = ["firstParent", "secondParent"];
    document.states.command.cases = [];
    const program = compilePolicyDocument(validatePolicyDocument(document));
    expect(
      required(program.states.command, "command state")
        .cases.filter((entry) => entry.origin === "fragment:leaf")
        .map((entry) => entry.source),
    ).toEqual(["$.fragments.leaf.cases[0]", "$.fragments.leaf.cases[0]"]);
    const result = createDslPolicy(program, source).evaluateWithTrace(event([{ kind: "known", value: "run" }]));
    expect(result.steps[0]?.source).toBe("$.fragments.leaf.cases[0]");
  });
});

function environmentConditionPolicy(condition: Record<string, unknown>): Record<string, unknown> {
  return {
    language: "safety-core/bash-policy-v1",
    layer: "permission",
    select: [{ kind: "invocation" }],
    registers: {},
    start: "start",
    states: {
      start: {
        cases: [{ when: condition, action: { decision: "allow", reason: ["environment condition"] } }],
        default: { decision: "defer" },
        end: { decision: "defer" },
      },
    },
  };
}

function unknownWord(): ResolvedWord {
  return { kind: "unknown", reason: { kind: "unknown-variable", span: { start: 0, end: 0 } } };
}

function required<T>(value: T | undefined, label: string): T {
  if (value === undefined) {
    throw new Error(`Expected ${label}`);
  }
  return value;
}

function lcg(seed: number): () => number {
  let state = seed;
  return () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state;
  };
}
