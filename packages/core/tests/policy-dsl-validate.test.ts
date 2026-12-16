import { describe, test } from "node:test";
import { expect } from "./helpers/test-expect.ts";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { BUILTINS_V1, BUILTINS_V2 } from "../src/policy/dsl/builtins.ts";
import { compilePolicyDocument } from "../src/policy/dsl/compile.ts";
import {
  POLICY_LANGUAGE_V1,
  POLICY_LANGUAGE_V2,
  parsePolicyDocument,
  validatePolicyDecisionReachability,
  validatePolicyDocument,
  validatePolicyStateReachability,
} from "../src/policy/dsl/validate.ts";

type RawPolicyDocument = Record<string, any>;

const policy = (): RawPolicyDocument => ({
  language: POLICY_LANGUAGE_V1,
  layer: "permission",
  select: [{ kind: "invocation" }],
  registers: {
    seen: { type: "bool", initial: false },
    mode: { type: "enum", values: ["read", "write"], initial: "read" },
    count: { type: "count", max: 3, initial: 0 },
    value: { type: "inputRef", initial: null },
  },
  options: {
    namespace: {
      names: ["-n", "--namespace"],
      value: "required",
      forms: ["separate", "attachedShort", "equalsLong", "cluster"],
      availableIn: "*",
      set: { value: { ref: "option.value" } },
    },
  },
  start: "command",
  states: {
    command: {
      cases: [
        {
          when: { call: "equals", args: [{ ref: "word" }, "get"] },
          action: { consume: "word", next: "tail", set: { seen: true } },
        },
      ],
      default: { decision: "ignore" },
      end: { decision: "ignore" },
    },
    tail: {
      cases: [{ when: true, action: { consume: "word", next: "tail", set: { count: 1 } } }],
      default: { decision: "defer" },
      end: { decision: "allow", reason: ["approved ", { ref: "value" }], audit: { namespace: { ref: "value" } } },
    },
  },
});

function invalid(mutator: (document: RawPolicyDocument) => void): void {
  const document = policy();
  mutator(document);
  expect(() => validatePolicyDocument(document)).toThrow();
}

describe("DCRM JSON policy validation", () => {
  test("parses the exact v1 document and compiles ordered options", () => {
    const ast = parsePolicyDocument(JSON.stringify(policy()));
    const compiled = compilePolicyDocument(ast);
    const command = required(compiled.states.command, "command state");
    const tail = required(compiled.states.tail, "tail state");
    const namespace = required(compiled.options.namespace, "namespace option");

    expect(compiled.language).toBe(POLICY_LANGUAGE_V1);
    expect(command.cases[0]?.origin).toBe("option:namespace");
    expect(command.cases[1]?.origin).toBe("state:command");
    expect(tail.cases[0]?.origin).toBe("option:namespace");
    expect(namespace).toEqual({
      names: ["-n", "--namespace"],
      value: "required",
      forms: ["separate", "attachedShort", "equalsLong", "cluster"],
      availableIn: "*",
      set: { value: { ref: "option.value" } },
    });
    expect(command.cases[0]?.action).toMatchObject({
      kind: "option",
      forms: ["separate", "attachedShort", "equalsLong", "cluster"],
      value: "required",
      minProgress: 1,
      clusterByteProgress: true,
    });
    expect(
      Object.values(compiled.states).every(
        (state) => state.default.kind === "terminal" && state.end.kind === "terminal",
      ),
    ).toBe(true);
    expect(compiled.metrics.transitions).toBeGreaterThan(0);
  });

  test("lowers machine-wide and state-local options in declaration order", () => {
    const document = policy();
    document.options.tailFlag = { names: ["--tail"], value: "absent", forms: [], availableIn: ["tail"] };
    const compiled = compilePolicyDocument(validatePolicyDocument(document));
    const command = required(compiled.states.command, "command state");
    const tail = required(compiled.states.tail, "tail state");
    const tailFlag = required(compiled.options.tailFlag, "tailFlag option");

    expect(command.cases.map((entry) => entry.origin)).toEqual(["option:namespace", "state:command"]);
    expect(tail.cases.map((entry) => entry.origin)).toEqual(["option:namespace", "option:tailFlag", "state:tail"]);
    expect(tailFlag).toMatchObject({ names: ["--tail"], availableIn: ["tail"] });
  });

  test("rejects exact-version and unknown-key violations", () => {
    invalid((document) => {
      document.language = "safety-core/bash-policy-v3";
    });
    invalid((document) => {
      document.unrecognized = true;
    });
    invalid((document) => {
      document.states.command.unrecognized = true;
    });
    invalid((document) => {
      document.states.command.cases[0].action.unrecognized = true;
    });
    expect(() =>
      parsePolicyDocument('{"language":"safety-core/bash-policy-v1","language":"safety-core/bash-policy-v1"}'),
    ).toThrow("duplicate JSON object key");
  });

  test("rejects trailing JSON input after a complete policy document", () => {
    expect(() => parsePolicyDocument(`${JSON.stringify(policy())}{}`)).toThrow("unexpected trailing JSON input");
  });

  test("requires resolved unique names and terminal default/end behavior", () => {
    invalid((document) => {
      document.start = "missing";
    });
    invalid((document) => {
      document.states.command.cases[0].action.next = "missing";
    });
    invalid((document) => {
      document.states.command.default = { consume: "word", next: "command" };
    });
    invalid((document) => {
      document.states.command.end = { consume: "word", next: "command" };
    });
    invalid((document) => {
      document.registers = { "bad-name!": { type: "bool", initial: false } };
    });
  });

  test("rejects declared states that no transition can reach from start", () => {
    const orphan = policy();
    orphan.states.orphan = { cases: [], default: { decision: "ignore" }, end: { decision: "ignore" } };
    expect(() => validatePolicyStateReachability(validatePolicyDocument(orphan))).toThrow(
      "state orphan is unreachable",
    );

    const fragment = policy();
    fragment.fragments = { move: { cases: [{ when: true, action: { consume: "word", next: "orphan" } }] } };
    fragment.states.command.fragments = ["move"];
    fragment.states.orphan = { cases: [], default: { decision: "ignore" }, end: { decision: "ignore" } };
    expect(() => validatePolicyStateReachability(validatePolicyDocument(fragment))).not.toThrow();
  });

  test("rejects a permission policy with no reachable allow or deny decision", () => {
    const document = policy();
    document.states.tail.default = { decision: "defer" };
    document.states.tail.end = { decision: "defer" };
    expect(() => validatePolicyDecisionReachability(validatePolicyDocument(document))).toThrow(
      "$.states: permission policy has no reachable allow or deny decision and can only defer",
    );
  });

  test("ignores allow and deny terminals that are unreachable from start", () => {
    const document = policy();
    document.states.command.cases = [];
    expect(() => validatePolicyDecisionReachability(validatePolicyDocument(document))).toThrow(
      "permission policy has no reachable allow or deny decision",
    );
  });

  test("accepts reachable deny terminals and guard policies without allow", () => {
    const denied = policy();
    denied.states.tail.end = { decision: "deny", reason: ["blocked"] };
    expect(() => validatePolicyDecisionReachability(validatePolicyDocument(denied))).not.toThrow();

    const guard = policy();
    guard.layer = "guard";
    guard.states.tail.end = { decision: "defer" };
    expect(() => validatePolicyDecisionReachability(validatePolicyDocument(guard))).not.toThrow();
  });

  test("counts allow and deny terminals contributed by reachable fragments", () => {
    const reachable = policy();
    reachable.states.tail.end = { decision: "defer" };
    reachable.fragments = {
      permit: { cases: [{ when: true, action: { decision: "deny", reason: ["fragment rejection"] } }] },
    };
    reachable.states.command.fragments = ["permit"];
    expect(() => validatePolicyDecisionReachability(validatePolicyDocument(reachable))).not.toThrow();

    const unreachable = policy();
    unreachable.states.command.cases = [];
    unreachable.states.tail.end = { decision: "defer" };
    unreachable.fragments = {
      permit: { cases: [{ when: true, action: { decision: "allow", reason: ["unreachable fragment"] } }] },
    };
    unreachable.states.tail.fragments = ["permit"];
    expect(() => validatePolicyDecisionReachability(validatePolicyDocument(unreachable))).toThrow(
      "permission policy has no reachable allow or deny decision",
    );
  });

  test("enforces action and expression typing and guard capabilities", () => {
    invalid((document) => {
      document.states.command.cases[0].when = "not-a-boolean";
    });
    invalid((document) => {
      document.states.command.cases[0].action.set = { seen: "not-a-bool" };
    });
    invalid((document) => {
      document.states.command.cases[0].action.set = { unknown: true };
    });
    invalid((document) => {
      document.states.command.cases[0].when = { call: "doesNotExist", args: [] };
    });
    invalid((document) => {
      document.layer = "guard";
      document.states.tail.end.decision = "allow";
    });
    invalid((document) => {
      document.registers.otherMode = { type: "enum", values: ["other"], initial: "other" };
      document.states.command.cases[0].action.set = { mode: { ref: "otherMode" } };
    });
    invalid((document) => {
      document.states.command.cases[0].action.set = { mode: { call: "asciiLower", args: ["READ"] } };
    });
    invalid((document) => {
      document.registers.larger = { type: "count", max: 4, initial: 0 };
      document.states.command.cases[0].action.set = { count: { ref: "larger" } };
    });
    invalid((document) => {
      document.states.command.cases[0].action.set = { count: { call: "parseBoundedInt", args: [{ ref: "word" }, 4] } };
    });
    expect(() =>
      validatePolicyDocument(withAssignment({ count: { call: "parseBoundedInt", args: [{ ref: "word" }, 3] } })),
    ).not.toThrow();
  });

  test("proves every compiled nonterminal transition consumes forward progress", () => {
    invalid((document) => {
      document.states.command.cases[0].action.consume = 0;
    });
    invalid((document) => {
      document.states.command.cases[0].action.consume = "clusterByte";
    });
    invalid((document) => {
      document.options.namespace.forms = ["separate"];
      document.options.namespace.value = "absent";
    });
    invalid((document) => {
      document.options.namespace.forms = [];
      document.options.namespace.value = "absent";
    });

    const compiled = compilePolicyDocument(validatePolicyDocument(policy()));
    for (const state of Object.values(compiled.states)) {
      for (const entry of state.cases) {
        if (entry.action.kind === "transition") {
          expect(entry.action.progress).toBeGreaterThan(0);
        }
      }
    }
  });

  test("rejects cyclic fragments, nested/dynamic folds, and source size excess", () => {
    invalid((document) => {
      document.fragments = {
        first: { uses: ["second"], cases: [] },
        second: { uses: ["first"], cases: [] },
      };
      document.states.command.fragments = ["first"];
    });
    invalid((document) => {
      document.folds = {
        redirects: { collection: "redirects", operation: "any", when: { ref: "fold.item" }, fold: "other" },
      };
    });
    invalid((document) => {
      document.folds = { redirects: { collection: "register.values", operation: "any", when: true } };
    });
    invalid((document) => {
      document.fragments = { invalid: { cases: [{ when: true, action: { consume: "word", next: "absent" } }] } };
      document.states.command.fragments = ["invalid"];
    });
    invalid((document) => {
      document.states = Object.fromEntries(
        Array.from({ length: 513 }, (_, index) => [
          `s${index}`,
          { cases: [], default: { decision: "ignore" }, end: { decision: "ignore" } },
        ]),
      );
      document.start = "s0";
    });
    invalid((document) => {
      document.select = Array.from({ length: 257 }, () => ({ kind: "invocation" }));
    });
    invalid((document) => {
      document.options.namespace.names = Array.from({ length: 17 }, (_, index) => `--option-${index}`);
    });
    invalid((document) => {
      document.states.command.cases[0].when = { all: Array.from({ length: 32_769 }, () => true) };
    });
    invalid((document) => {
      document.states.tail.end.audit = { items: Array.from({ length: 4_097 }, () => null) };
    });
    expect(() => validatePolicyDocument(withAuditItems(4_095))).not.toThrow();
  });

  test("rejects malformed restricted regular expressions", () => {
    for (const pattern of ["[", "[]", "\\q", "a]", "a+", "^a^", "[z-a]"]) {
      invalid((document) => {
        document.states.command.cases[0].when = { call: "linearRegex", args: [{ ref: "word" }, pattern] };
      });
    }
    expect(() =>
      validatePolicyDocument(withWhen({ call: "linearRegex", args: [{ ref: "word" }, "^[a-zA-Z._-]$"] })),
    ).not.toThrow();
  });

  test("rejects shared fragment DAG expansion before compilation allocates it", () => {
    const document = policy();
    const fragments: Record<string, unknown> = {
      leaf: { cases: [{ when: true, action: { consume: "word", next: "command" } }] },
    };
    let previous = "leaf";
    for (let index = 0; index < 12; index++) {
      const left = `left${index}`;
      const right = `right${index}`;
      const next = `join${index}`;
      fragments[left] = { uses: [previous], cases: [] };
      fragments[right] = { uses: [previous], cases: [] };
      fragments[next] = { uses: [left, right], cases: [] };
      previous = next;
    }
    document.fragments = fragments;
    document.states.command.fragments = [previous];
    expect(() => validatePolicyDocument(document)).toThrow("expanded fragment");
  });

  test("freezes a closed v1 catalogue with total documented operations", () => {
    expect(BUILTINS_V1.equals).toMatchObject({ args: ["stringish", "stringish"], result: "bool", complexity: "O(n)" });
    expect(BUILTINS_V1.linearRegex).toMatchObject({ total: true, complexity: "O(n + m)" });
    expect(Object.isFrozen(BUILTINS_V1)).toBe(true);
  });

  test("documents both closed catalogues and the cursor progress proof", () => {
    const documentation = readFileSync(new URL("../../../docs/policy-dsl.md", import.meta.url), "utf8");
    for (const name of Object.keys(BUILTINS_V2)) {
      expect(documentation).toContain(`\`${name}\``);
    }
    expect(documentation).toContain(POLICY_LANGUAGE_V1);
    expect(documentation).toContain(POLICY_LANGUAGE_V2);
    expect(documentation).toContain("strictly decreases a finite natural number");
  });

  test("property: generated valid and invalid machines are classified deterministically", () => {
    for (let seed = 0; seed < 256; seed++) {
      const document = policy();
      const stateCount = (seed % 12) + 1;
      document.states = Object.fromEntries(
        Array.from({ length: stateCount }, (_, index) => [
          `state${index}`,
          {
            cases:
              index + 1 < stateCount ? [{ when: true, action: { consume: "word", next: `state${index + 1}` } }] : [],
            default: { decision: "ignore" },
            end: { decision: "ignore" },
          },
        ]),
      );
      document.start = "state0";
      expect(() => compilePolicyDocument(validatePolicyDocument(document)), `valid seed ${seed}`).not.toThrow();

      (document.states[`state${stateCount - 1}`] as Record<string, any>).cases = [
        { when: true, action: { consume: "word", next: "absent" } },
      ];
      expect(() => validatePolicyDocument(document), `invalid seed ${seed}`).toThrow("unknown state");
    }
  });

  test("property: state reachability is accepted exactly when every generated state has an incoming route", () => {
    for (let seed = 0; seed < 256; seed++) {
      const document = policy();
      const stateCount = 2 + (seed % 12);
      const reachableCount = 1 + (seed % stateCount);
      document.states = Object.fromEntries(
        Array.from({ length: stateCount }, (_, index) => [
          `state${index}`,
          {
            cases: [
              {
                when: true,
                action: { consume: "word", next: `state${index + 1 < reachableCount ? index + 1 : index}` },
              },
            ],
            default: { decision: "ignore" },
            end: { decision: "ignore" },
          },
        ]),
      );
      document.start = "state0";
      const validation = () => validatePolicyStateReachability(validatePolicyDocument(document));
      if (reachableCount === stateCount) {
        expect(validation, `seed ${seed}`).not.toThrow();
      } else {
        expect(validation, `seed ${seed}`).toThrow(`state${reachableCount} is unreachable`);
      }
    }
  });

  test("property: decision reachability accepts exactly when a reachable terminal allows or denies", () => {
    const decisions = ["ignore", "defer", "allow", "deny"] as const;
    const terminal = (decision: (typeof decisions)[number]) =>
      decision === "allow" || decision === "deny" ? { decision, reason: ["authorization"] } : { decision };
    for (let seed = 0; seed < 256; seed++) {
      const document = policy();
      const stateCount = 1 + (seed % 8);
      const reachableCount = 1 + (seed % stateCount);
      document.states = Object.fromEntries(
        Array.from({ length: stateCount }, (_, index) => [
          `state${index}`,
          {
            cases: [
              {
                when: true,
                action: {
                  consume: "word",
                  next:
                    index < reachableCount ? `state${index + 1 < reachableCount ? index + 1 : index}` : `state${index}`,
                },
              },
            ],
            default: terminal(decisions[(seed >> (index * 2)) & 3]!),
            end: terminal(decisions[(seed >> (index * 2 + 1)) & 3]!),
          },
        ]),
      );
      document.start = "state0";
      const fragmentDecision = decisions[(seed >> 4) & 3]!;
      const useFragment = seed % 3 === 0;
      document.fragments = { gate: { cases: [{ when: true, action: terminal(fragmentDecision) }] } };
      if (useFragment) {
        document.states.state0.fragments = ["gate"];
      }

      const authorized = (decision: (typeof decisions)[number]) => decision === "allow" || decision === "deny";
      const expected =
        (useFragment && authorized(fragmentDecision)) ||
        Array.from({ length: reachableCount }, (_, index) => `state${index}`).some((name) => {
          const state = document.states[name] as Record<string, any>;
          return authorized(state.default.decision) || authorized(state.end.decision);
        });
      const validation = () => validatePolicyDecisionReachability(validatePolicyDocument(document));
      if (expected) {
        expect(validation, `seed ${seed}`).not.toThrow();
      } else {
        expect(validation, `seed ${seed}`).toThrow(
          "permission policy has no reachable allow or deny decision and can only defer",
        );
      }
    }
  });

  test("property: validation work grows linearly with source node count", () => {
    const measures: number[] = [];
    const work: number[] = [];
    for (const stateCount of [8, 16, 32, 64, 128]) {
      const document = policy();
      document.states = Object.fromEntries(
        Array.from({ length: stateCount }, (_, index) => [
          `state${index}`,
          {
            cases: [{ when: true, action: { consume: "word", next: `state${Math.min(index + 1, stateCount - 1)}` } }],
            default: { decision: "ignore" },
            end: { decision: "ignore" },
          },
        ]),
      );
      document.start = "state0";
      const metrics = validatePolicyDocument(document).metrics;
      measures.push(metrics.nodes);
      work.push(metrics.validationWork);
    }
    expect(measures).toEqual([8, 16, 32, 64, 128].map((count) => expect.any(Number)));
    expect(measures[4]! / measures[0]!).toBeLessThan(20);
    expect(work[4]! / work[0]!).toBeLessThan(20);
  });

  test("property: enum domain equality uses one observable comparison per assignment", () => {
    for (const domainSize of [32, 128, 512]) {
      for (const caseCount of [8, 32, 128]) {
        let comparisons = 0;
        let tableEntries = 0;
        const metrics = validatePolicyDocument(enumAssignmentDocument(caseCount, domainSize), {
          onEnumDomainComparison: () => {
            comparisons++;
          },
          onEnumDomainTableEntry: () => {
            tableEntries++;
          },
        }).metrics;
        expect(metrics.enumDomainChecks, `domain ${domainSize}, cases ${caseCount}`).toBe(caseCount);
        expect(metrics.enumDomainComparisons, `domain ${domainSize}, cases ${caseCount}`).toBe(caseCount);
        expect(comparisons, `domain ${domainSize}, cases ${caseCount}`).toBe(caseCount);
        expect(tableEntries, `domain ${domainSize}, cases ${caseCount}`).toBe(domainSize * 2);
      }
    }

    let fixedComparisonCalls = 0;
    let fixedTableEntries = 0;
    const fixedDomain = validatePolicyDocument(enumAssignmentDocument(128, 512), {
      onEnumDomainComparison: () => {
        fixedComparisonCalls++;
      },
      onEnumDomainTableEntry: () => {
        fixedTableEntries++;
      },
    }).metrics;
    let largerComparisonCalls = 0;
    let largerTableEntries = 0;
    const largerDomain = validatePolicyDocument(enumAssignmentDocument(128, 1_024), {
      onEnumDomainComparison: () => {
        largerComparisonCalls++;
      },
      onEnumDomainTableEntry: () => {
        largerTableEntries++;
      },
    }).metrics;
    expect(largerDomain.enumDomainComparisons).toBe(fixedDomain.enumDomainComparisons);
    expect(largerComparisonCalls).toBe(fixedComparisonCalls);
    expect(fixedTableEntries).toBe(512 * 2);
    expect(largerTableEntries).toBe(1_024 * 2);
    expect(largerDomain.validationWork - fixedDomain.validationWork).toBeLessThan(2_100);
  });

  test("property: cluster options retain every valid form without synthetic unterminated states", () => {
    const forms = ["separate", "attachedShort", "equalsLong", "cluster"];
    for (let mask = 1; mask < 16; mask++) {
      const document = policy();
      document.options.namespace.forms = forms.filter((_, index) => (mask & (1 << index)) !== 0);
      if (
        !document.options.namespace.forms.includes("attachedShort") &&
        !document.options.namespace.forms.includes("cluster")
      ) {
        document.options.namespace.names = ["--namespace"];
      }
      if (!document.options.namespace.forms.includes("equalsLong")) {
        document.options.namespace.names = ["-n"];
      }
      const compiled = compilePolicyDocument(validatePolicyDocument(document));
      expect(required(compiled.options.namespace, "namespace option").forms, `mask ${mask}`).toEqual(
        document.options.namespace.forms,
      );
      expect(
        Object.values(compiled.states).every(
          (state) => state.default.kind === "terminal" && state.end.kind === "terminal",
        ),
        `mask ${mask}`,
      ).toBe(true);
    }
  });

  test("property: bounded shared fragment DAGs compile to their exact materialized case count", () => {
    for (let depth = 0; depth < 10; depth++) {
      const document = sharedFragmentDocument(depth);
      const compiled = compilePolicyDocument(validatePolicyDocument(document));
      expect(
        required(compiled.states.command, "command state").cases.filter((entry) => entry.origin.startsWith("fragment:"))
          .length,
        `depth ${depth}`,
      ).toBe(2 ** depth);
    }
  });

  test("every packaged policy passes state and decision reachability", () => {
    const root = fileURLToPath(new URL("../../../policies/dsl/", import.meta.url));
    const paths = readdirSync(root, { recursive: true })
      .map((path) => String(path))
      .filter((path) => path.endsWith(".policy.json"))
      .sort();
    expect(paths.length).toBeGreaterThan(0);
    for (const path of paths) {
      const policyPath = join(root, path);
      const document = parsePolicyDocument(readFileSync(policyPath, "utf8"));
      expect(() => validatePolicyStateReachability(document), policyPath).not.toThrow();
      expect(() => validatePolicyDecisionReachability(document), policyPath).not.toThrow();
    }
  });
});

function withWhen(when: unknown): RawPolicyDocument {
  const document = policy();
  document.states.command.cases[0].when = when;
  return document;
}

function withAssignment(set: Record<string, unknown>): RawPolicyDocument {
  const document = policy();
  document.states.command.cases[0].action.set = set;
  return document;
}

function sharedFragmentDocument(depth: number): RawPolicyDocument {
  const document = policy();
  const fragments: Record<string, unknown> = {
    leaf: { cases: [{ when: true, action: { consume: "word", next: "command" } }] },
  };
  let previous = "leaf";
  for (let index = 0; index < depth; index++) {
    const left = `left${index}`;
    const right = `right${index}`;
    const next = `join${index}`;
    fragments[left] = { uses: [previous], cases: [] };
    fragments[right] = { uses: [previous], cases: [] };
    fragments[next] = { uses: [left, right], cases: [] };
    previous = next;
  }
  document.fragments = fragments;
  document.states.command.fragments = [previous];
  return document;
}

function withAuditItems(count: number): RawPolicyDocument {
  const document = policy();
  document.states.tail.end.audit = { items: Array.from({ length: count }, () => null) };
  return document;
}

function enumAssignmentDocument(caseCount: number, domainSize: number): RawPolicyDocument {
  const document = policy();
  const values = Array.from({ length: domainSize }, (_, index) => `v${index}`);
  document.registers.mode = { type: "enum", values, initial: "v0" };
  document.registers.sourceMode = { type: "enum", values: [...values], initial: "v0" };
  document.states.command.cases = Array.from({ length: caseCount }, () => ({
    when: true,
    action: { consume: "word", next: "command", set: { mode: { ref: "sourceMode" } } },
  }));
  return document;
}

function required<T>(value: T | undefined, label: string): T {
  if (value === undefined) {
    throw new Error(`Expected ${label}`);
  }
  return value;
}
