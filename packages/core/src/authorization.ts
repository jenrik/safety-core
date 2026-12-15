import { dispatchCommand, preflightCommand } from "./bash/dispatch.js";
import {
  fromFilteredInitialEnvironment,
  fromInitialEnvironment,
  fromVerifiedInitialEnvironment,
} from "./bash/environment.js";
import { failure } from "./bash/outcome.js";
import { type BashAnalysisLimits, DEFAULT_BASH_ANALYSIS_LIMITS, runSteps } from "./bash/runner.js";
import { walkProgram } from "./bash/walker.js";
import { evaluatePolicyEvents } from "./policy/evaluate.js";
import { projectExecutionGapEvent } from "./policy/events.js";
import {
  type HarnessFileAccessRequest,
  type HarnessFilePermissionCheck,
  redirectIsUnmodeled,
  shellFileAccesses,
} from "./policy/file-permissions.js";
import { type ExecutableFilesystem, unavailableExecutableFilesystem } from "./policy/filesystem.js";
import type { BashPolicyAnalysis, BashPolicyEvent, PolicyEvaluation, ValidatedBashPolicy } from "./policy/types.js";
import type { BashParser } from "./shell.js";

export type BashInitialEnvironment =
  | { readonly kind: "unavailable" }
  | { readonly kind: "verified"; readonly values: Readonly<Record<string, string>> }
  | { readonly kind: "filtered"; readonly values: Readonly<Record<string, string>>; readonly unset: readonly string[] };

export interface BashPolicyAnalysisOptions {
  readonly parser: BashParser;
  readonly source: string;
  readonly limits?: BashAnalysisLimits;
  readonly initialEnvironment?: BashInitialEnvironment;
  readonly policies: readonly ValidatedBashPolicy[];
  /** Supplied by live harness adapters; omitted evaluation is offline-safe. */
  readonly cwd?: string;
  readonly executableFilesystem?: ExecutableFilesystem;
}

export interface BashPolicyEvaluation extends PolicyEvaluation {
  readonly events: readonly BashPolicyEvent[];
  readonly analysis: BashPolicyAnalysis;
  readonly commandDecision?: PolicyEvaluation["decision"];
  readonly fileAccesses?: readonly HarnessFileAccessRequest[];
  readonly filePermissionChecks?: readonly HarnessFilePermissionCheck[];
}

/** Analyze Bash exclusively through the supplied loaded generic policy set. */
export function analyzeBashWithPolicies(options: BashPolicyAnalysisOptions): BashPolicyEvaluation {
  const limits = options.limits ?? DEFAULT_BASH_ANALYSIS_LIMITS;
  const environment = initialEnvironment(options.initialEnvironment, limits);
  const parsed = options.parser.parse(options.source);
  const program = parsed.kind === "parse-failure" ? parsed.program : parsed;
  const events: BashPolicyEvent[] = [];
  if (parsed.kind === "parse-failure") {
    events.push(
      projectExecutionGapEvent("source-parse-failure", {
        environment,
        span: parsed.span,
        provenance: { route: ["direct"] },
        inPipeline: false,
        processEffect: "none",
      }),
    );
  }
  const initial = walkProgram(
    program,
    {
      environment,
      parser: options.parser,
      dispatchCommand,
      preflightCommand,
      recordPolicyEvent: (event) => {
        events.push(event);
        if (event.kind === "invocation" && (event.ownRedirects ?? event.redirects).some(redirectIsUnmodeled)) {
          events.push(
            projectExecutionGapEvent("unsupported-shell-redirect", {
              environment,
              span: event.span,
              provenance: event.provenance,
              inPipeline: event.inPipeline,
              processEffect: event.processEffect,
            }),
          );
        }
      },
      ...(options.cwd === undefined ? {} : { cwd: options.cwd }),
      executableFilesystem: options.executableFilesystem ?? unavailableExecutableFilesystem,
    },
    parsed.kind === "parse-failure" ? failure(parsed.span) : undefined,
  );
  const completed = runSteps(initial, limits);
  const analysis = Object.freeze({ complete: completed.outcome.kind !== "failure" });
  const evaluated = evaluatePolicyEvents(Object.freeze([...events]), options.policies, analysis);
  const commandDecision = completed.outcome.kind === "deny" ? "deny" : evaluated.decision;
  const fileAccesses = shellFileAccesses(events);
  return Object.freeze({
    // Structural walker denials always win, independent of policy coverage.
    decision: commandDecision === "allow" && fileAccesses.length > 0 ? "defer" : commandDecision,
    commandDecision,
    fileAccesses,
    traces: evaluated.traces,
    events: Object.freeze([...events]),
    analysis,
  });
}

function initialEnvironment(initial: BashInitialEnvironment | undefined, limits: BashAnalysisLimits) {
  const budgets = Object.freeze({
    functionDepth: limits.maxFunctionDepth,
    nestedScriptDepth: limits.maxNestedScriptDepth,
    steps: limits.maxSteps,
    workItems: limits.maxWorkItems,
  });
  if (initial?.kind === "verified") {
    return fromVerifiedInitialEnvironment(initial.values, budgets);
  }
  if (initial?.kind === "filtered") {
    return fromFilteredInitialEnvironment(initial.values, initial.unset, budgets);
  }
  return fromInitialEnvironment({}, budgets);
}
