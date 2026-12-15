import { projectExecutionGapEvent, projectInvocationEvent } from "../policy/events.js";
import type { ExecutableFilesystem } from "../policy/filesystem.js";
import type { BashPolicyEvent } from "../policy/types.js";
import type { BashParser } from "../shell.js";
import type { BashCommand, BashFunction, BashProgram, BashStatement, BashWord, SourceSpan } from "./cst.js";
import {
  assignBinding,
  assignLocalBinding,
  type BindingValue,
  type Environment,
  endCommandOverlay,
  hasBinding,
  known,
  lookupBinding,
  pushFunctionFrame,
  pushSubshellFrame,
  returnFromFunctionFrame,
  setExported,
  taintFrame,
  unknown,
} from "./environment.js";
import {
  type NormalizedCommand,
  type NormalizedRedirect,
  normalizeCommand,
  normalizedInvocation,
  normalizeRedirect,
  type ResolvedWord,
} from "./expand.js";
import { transitionBuiltin } from "./handlers/builtins.js";
import { importBashFunctions, isImportedBashFunction, markImportedBashFunction } from "./imported-functions.js";
import { type BashIoContext, inheritedBashIo, redirectBashIo } from "./io.js";
import { type OptionGrammar, scanOptions } from "./options.js";
import {
  type AnalysisBudget,
  analysisFailure,
  appendOutcomeSummary,
  dynamicExecutableIndeterminate,
  emptyOutcomeSummary,
  failure,
  indeterminate,
  materializeOutcomeSummary,
  mergeOutcomeSummaries,
  type Outcome,
  type OutcomeSummary,
  outcomeSummaryIsDeny,
  policyDeny,
  safe,
  strongestOutcome,
} from "./outcome.js";
import { analyzeSecretRedirectInvocation } from "./policies/secrets.js";
import { type BashExecutionTargetKind, type BashLookupDomain, resolveBashExecutionTarget } from "./resolution.js";
import type { DispatchTarget, Step } from "./runner.js";
import {
  type BashShellState,
  completeShellState,
  defineShellFunction,
  forkShellState,
  initialShellState,
  joinShellStates,
  taintShellState,
  withDirectoryChange,
  withShellEnvironment,
} from "./state.js";

export interface BashWalkContext {
  readonly environment: Environment;
  readonly parser: BashParser;
  /** Structural shell dispatch; command permissions are evaluated from events. */
  readonly dispatchCommand: (request: BashDispatchRequest) => BashDispatchResult;
  /** Deny-only structural check that runs before retained substitutions. */
  readonly preflightCommand: (request: BashPreflightRequest) => BashPreflightResult;
  /** Shadow-only generic policy trace sink; it cannot alter traversal. */
  readonly recordPolicyEvent?: (event: BashPolicyEvent) => void;
  /** Explicit filesystem facts for event-only executable identity projection. */
  readonly cwd?: string;
  readonly executableFilesystem?: ExecutableFilesystem;
}

/** Metadata-only execution route; never contains source, arguments, or values. */
export type BashExecutionRoute =
  | "direct"
  | "transparent-wrapper"
  | "eval"
  | "source"
  | "shell-startup"
  | "shell-command"
  | "imported-function"
  | "binding-derived-script";

export interface BashExecutionProvenance {
  readonly route: readonly BashExecutionRoute[];
}

const DIRECT_PROVENANCE: BashExecutionProvenance = Object.freeze({ route: Object.freeze(["direct"] as const) });

export interface BashDispatchRequest {
  readonly command: NormalizedCommand;
  /** Source provenance for redacted outcome evidence emitted by a command handler. */
  readonly span: SourceSpan;
  readonly environment: Environment;
  readonly functionDepth: number;
  readonly nestedScriptDepth: number;
  /** True when the command receives pipeline input whose contents are not modeled. */
  readonly inPipeline: boolean;
  readonly provenance: BashExecutionProvenance;
  readonly processEffect: ProcessEffect;
  /** Assignments on commands enclosing a nested substitution. */
  readonly assignmentContext?: Readonly<Record<string, BindingValue>>;
  readonly prefixAssignmentContext?: Readonly<Record<string, BindingValue>>;
  readonly executionTarget: BashExecutionTargetKind;
  readonly cwd?: string;
  readonly executableFilesystem?: ExecutableFilesystem;
  /** Optional immutable event sink used by generic shadow policy evaluation. */
  readonly recordPolicyEvent?: (event: BashPolicyEvent) => void;
  /** Returns a scheduled nested script without giving dispatch code ambient execution access. */
  readonly continueWithSource: (
    source: string,
    environment?: Environment,
    options?: BashChildExecutionOptions,
  ) => BashDispatchResult;
  /** Schedules an argv child directly, without interpreting its words as Bash source. */
  readonly continueWithInvocation: (
    words: readonly ResolvedWord[],
    environment?: Environment,
    options?: BashChildExecutionOptions,
  ) => BashDispatchResult;
  /** Records an execution route whose child representation is unsupported. */
  readonly continueWithOpaque: (
    reason: ExecutionUnknownReason,
    environment?: Environment,
    options?: BashChildExecutionOptions,
  ) => BashDispatchResult;
}

export type BashPreflightRequest = Pick<
  BashDispatchRequest,
  | "command"
  | "span"
  | "environment"
  | "inPipeline"
  | "provenance"
  | "processEffect"
  | "recordPolicyEvent"
  | "cwd"
  | "executableFilesystem"
>;

export type BashPreflightResult = { readonly kind: "continue" } | Extract<Outcome, { readonly kind: "deny" }>;

/** Redacted classifications only; never include source, argv, paths, or values. */
export type ExecutionUnknownReason =
  | "structural-parse-failure"
  | "source-parse-failure"
  | "source-file-execution"
  | "shell-startup-execution"
  | "unsupported-shell-source"
  | "unsupported-execution";

export type ProcessEffect = "none" | "exec-replace" | "spawn-and-wait" | "spawn-async" | "spawn-repeated" | "unknown";

export type BashExecutionTarget =
  | {
      readonly kind: "invocation";
      readonly command: NormalizedCommand;
      readonly lookupDomain: BashLookupDomain;
    }
  | {
      readonly kind: "statements";
      readonly statements: readonly BashStatement[];
    }
  | {
      readonly kind: "source";
      readonly source: string;
      readonly dialect: "bash";
      readonly sourceDerivedFromBinding: boolean;
      readonly newShell?: "bash" | "other";
    }
  | {
      readonly kind: "opaque";
      readonly reason: ExecutionUnknownReason;
    };

export interface BashChildExecution {
  readonly target: BashExecutionTarget;
  readonly processEffect: ProcessEffect;
  readonly environment: Environment;
  readonly functionDepth: number;
  readonly nestedScriptDepth: number;
  /** Pipeline stdin remains unknown through transparent wrapper children. */
  readonly inPipeline: boolean;
  readonly isolate: boolean;
  /** Explicit caller-state replacement is conservatively unsupported. */
  readonly environmentExplicit: boolean;
  readonly provenance: BashExecutionProvenance;
}

export interface BashChildExecutionOptions {
  readonly isolate?: boolean;
  readonly route?: Exclude<BashExecutionRoute, "direct" | "binding-derived-script">;
  /** The source target was materialized from at least one binding. */
  readonly sourceDerivedFromBinding?: boolean;
  readonly processEffect?: ProcessEffect;
  readonly lookupDomain?: BashLookupDomain;
  readonly newShell?: "bash" | "other";
}

export type BashDispatchResult =
  | Outcome
  | {
      readonly outcome: Outcome;
      readonly children?: readonly BashChildExecution[];
    };

interface Path {
  readonly state: BashShellState;
  readonly outcome: OutcomeSummary;
  readonly writes: ReadonlySet<string>;
  readonly functionDepth: number;
  readonly nestedScriptDepth: number;
  readonly returned: boolean;
  readonly sourceDerivedFromBinding: boolean;
  readonly provenance: BashExecutionProvenance;
  readonly processEffect: ProcessEffect;
  /** Imported definitions have no span in the user's Bash source. */
  readonly sourceSpanOverride?: SourceSpan;
  readonly io: BashIoContext;
  readonly inheritedRedirects: readonly NormalizedRedirect[];
  /** Assignments enclosing a command substitution currently being evaluated. */
  readonly assignmentContext: Readonly<Record<string, BindingValue>>;
  readonly prefixAssignmentContext: Readonly<Record<string, BindingValue>>;
}

interface RetainedStatement {
  readonly statement: BashStatement;
  /** Assignment whose value contains this substitution (not a command prefix). */
  readonly captureName?: string;
}

interface StatementWork {
  readonly kind: "statements";
  readonly statements: readonly BashStatement[];
  readonly index: number;
  readonly path: Path;
  readonly complete: (path: Path) => void;
  readonly skipStatementRedirects?: boolean;
  readonly inPipeline?: boolean;
}

interface InvocationWork {
  readonly kind: "invocation";
  readonly command: NormalizedCommand;
  readonly path: Path;
  readonly complete: (path: Path) => void;
  readonly span: SourceSpan;
  readonly inPipeline: boolean;
  readonly lookupDomain: BashLookupDomain;
}

type Work = StatementWork | InvocationWork;

/**
 * Constructs an iterative authorization walk. Command policy is deliberately
 * injected, so this layer only models Bash statement and binding semantics.
 */
export function walkProgram(program: BashProgram, context: BashWalkContext, trailingOutcome?: Outcome): Step {
  const imported = importBashFunctions(context.parser, context.environment);
  if (imported.invalid) {
    context.recordPolicyEvent?.(
      projectExecutionGapEvent("invalid-imported-bash-function", {
        environment: context.environment,
        span: { start: 0, end: 0 },
        provenance: DIRECT_PROVENANCE,
        inPipeline: false,
        processEffect: "none",
      }),
    );
  }
  const initial = path(
    initialShellState(context.environment, imported.definitions, context.cwd ?? null),
    imported.invalid
      ? appendOutcomeSummary(emptyOutcomeSummary(), indeterminate({ start: 0, end: 0 }))
      : emptyOutcomeSummary(),
    new Set(),
    0,
    0,
    false,
    false,
    DIRECT_PROVENANCE,
    "none",
  );
  const target: DispatchTarget = {
    span: programSpan(program),
    functionDepth: 0,
    nestedScriptDepth: 0,
    run: () => evaluateProgram(program, context, initial, trailingOutcome),
    reportExecutionGap: (reason, environment, span) =>
      context.recordPolicyEvent?.(
        projectExecutionGapEvent(reason, {
          environment,
          span,
          provenance: DIRECT_PROVENANCE,
          inPipeline: false,
          processEffect: "none",
        }),
      ),
  };
  return freeze({ kind: "continue", state: context.environment, target, span: programSpan(program) });
}

function evaluateProgram(
  program: BashProgram,
  context: BashWalkContext,
  initial: Path,
  trailingOutcome?: Outcome,
): Step {
  const agenda: Work[] = [];
  const completed: Path[] = [];
  let denied: Outcome | undefined;
  let limitFailure: Outcome | undefined;
  let scheduled = 0;
  let steps = 0;

  const schedule = (work: Work): void => {
    if (scheduled >= initial.state.environment.budgets.workItems) {
      limitFailure ??= analysisFailure("max-work-items", programSpan(program));
      recordWorkGap(context, work, "max-work-items", programSpan(program));
      return;
    }
    scheduled++;
    agenda.push(work);
  };
  const finish = (result: Path): void => {
    completed.push(result);
  };
  schedule({
    kind: "statements",
    statements: program.statements,
    index: 0,
    path: initial,
    complete: (completedPath) => finish(trailingOutcome ? addOutcome(completedPath, trailingOutcome) : completedPath),
  });

  // maxWorkItems limits admission. Once exhausted, already-admitted work still
  // drains so a concrete denial cannot be hidden by a later admission failure.
  while (agenda.length > 0 && !denied) {
    const work = agenda.pop()!;
    if (steps >= initial.state.environment.budgets.steps) {
      limitFailure ??= analysisFailure("max-steps", statementSpan(work) ?? programSpan(program));
      recordWorkGap(context, work, "max-steps", statementSpan(work) ?? programSpan(program));
      for (const pending of agenda) {
        recordWorkGap(context, pending, "max-steps", statementSpan(pending) ?? programSpan(program));
      }
      break;
    }
    steps++;
    if (work.kind === "invocation") {
      executeNormalizedInvocation(
        work.command,
        work.path,
        context,
        work.complete,
        schedule,
        work.span,
        work.inPipeline,
        work.lookupDomain,
      );
      continue;
    }
    if (work.path.returned || work.index >= work.statements.length) {
      work.complete(work.path);
      continue;
    }

    const statement = work.statements[work.index]!;
    const restoreIo = (next: Path): Path =>
      freeze({ ...next, io: work.path.io, inheritedRedirects: work.path.inheritedRedirects });
    const continueWork = (next: Path): void =>
      schedule({
        kind: "statements",
        statements: work.statements,
        index: work.index + 1,
        path: restoreIo(next),
        complete: work.complete,
        ...(work.inPipeline !== undefined ? { inPipeline: work.inPipeline } : {}),
      });
    const completeWithDeny = (next: Path): void => {
      if (outcomeSummaryIsDeny(next.outcome)) {
        denied = materializeOutcomeSummary(next.outcome);
      } else {
        continueWork(next);
      }
    };

    if (statement.kind !== "command" && statement.kind !== "function" && !work.skipStatementRedirects) {
      const retained = retainedRedirectStatements(statement);
      const hasRedirect = "redirects" in statement && (statement.redirects?.length ?? 0) > 0;
      const redirectInvocation = statementRedirectInvocation(statement, work.path.state.environment);
      const secretRedirect = redirectInvocation && analyzeSecretRedirectInvocation(redirectInvocation);
      const resumeRedirected = (current: Path): void => {
        if (!redirectInvocation) {
          return;
        }
        recordInvocationEvent(
          redirectInvocation,
          current,
          context,
          statement.span,
          work.inPipeline ?? false,
          "builtin",
        );
        schedule({
          kind: "statements",
          statements: [statement],
          index: 0,
          path: withRedirectContext(current, redirectInvocation),
          complete: continueWork,
          skipStatementRedirects: true,
          ...(work.inPipeline !== undefined ? { inPipeline: work.inPipeline } : {}),
        });
      };
      if (secretRedirect?.kind === "deny") {
        recordInvocationEvent(redirectInvocation!, work.path, context, statement.span, work.inPipeline ?? false);
        completeWithDeny(addOutcome(work.path, policyDeny(statement.span, secretRedirect.evidence)));
        continue;
      }
      if (retained.length > 0) {
        if (work.path.nestedScriptDepth + 1 > work.path.state.environment.budgets.nestedScriptDepth) {
          recordPathGap(context, work.path, "max-nested-script-depth", statement.span, work.inPipeline ?? false);
          completeWithDeny(addOutcome(work.path, analysisFailure("max-nested-script-depth", statement.span)));
          continue;
        }
        const child = hasRedirect
          ? addOutcome(
              withEnvironment(
                work.path,
                pushSubshellFrame(work.path.state.environment),
                false,
                work.path.nestedScriptDepth + 1,
              ),
              indeterminate(statement.span),
            )
          : withEnvironment(
              work.path,
              pushSubshellFrame(work.path.state.environment),
              false,
              work.path.nestedScriptDepth + 1,
            );
        scheduleNested(
          retained,
          child,
          (finished) => {
            const nested = withEnvironment(
              work.path,
              work.path.state.environment,
              false,
              work.path.nestedScriptDepth,
              finished.outcome,
            );
            if (outcomeSummaryIsDeny(nested.outcome)) {
              completeWithDeny(nested);
              return;
            }
            resumeRedirected(nested);
          },
          schedule,
        );
        continue;
      }
      if (hasRedirect && redirectInvocation) {
        resumeRedirected(work.path);
        continue;
      }
    }

    switch (statement.kind) {
      case "command":
        executeCommand(
          statement,
          work.path,
          context,
          continueWork,
          completeWithDeny,
          schedule,
          true,
          work.inPipeline ?? false,
        );
        break;
      case "function":
        continueWork(withFunction(work.path, statement));
        break;
      case "group":
        scheduleNested(statement.statements, work.path, continueWork, schedule, work.inPipeline ?? false);
        break;
      case "subshell": {
        if (work.path.nestedScriptDepth + 1 > work.path.state.environment.budgets.nestedScriptDepth) {
          recordPathGap(context, work.path, "max-nested-script-depth", statement.span, work.inPipeline ?? false);
          completeWithDeny(addOutcome(work.path, analysisFailure("max-nested-script-depth", statement.span)));
          break;
        }
        const child = withEnvironment(
          work.path,
          pushSubshellFrame(work.path.state.environment),
          false,
          work.path.nestedScriptDepth + 1,
        );
        scheduleNested(
          statement.statements,
          child,
          (finished) =>
            continueWork(
              withEnvironment(
                work.path,
                work.path.state.environment,
                false,
                work.path.nestedScriptDepth,
                finished.outcome,
              ),
            ),
          schedule,
          work.inPipeline ?? false,
        );
        break;
      }
      case "pipeline":
        schedulePipeline(statement.statements, work.path, continueWork, schedule, statement.span, context);
        break;
      case "if":
        scheduleIf(statement, work.path, continueWork, schedule);
        break;
      case "time":
        if (statement.body) {
          scheduleChildExecutions(
            [
              freeze({
                target: freeze({ kind: "statements", statements: freeze([statement.body]) }),
                processEffect: "none",
                environment: work.path.state.environment,
                functionDepth: work.path.functionDepth,
                nestedScriptDepth: work.path.nestedScriptDepth,
                inPipeline: work.inPipeline ?? false,
                isolate: false,
                environmentExplicit: false,
                provenance: work.path.provenance,
              }),
            ],
            work.path,
            context,
            completeWithDeny,
            schedule,
            statement.span,
          );
        } else {
          continueWork(work.path);
        }
        break;
      case "coproc": {
        scheduleChildExecutions(
          [
            freeze({
              target: freeze({ kind: "statements", statements: freeze([statement.body]) }),
              processEffect: "spawn-async",
              environment: work.path.state.environment,
              functionDepth: work.path.functionDepth,
              nestedScriptDepth: work.path.nestedScriptDepth + 1,
              inPipeline: work.inPipeline ?? false,
              isolate: true,
              environmentExplicit: false,
              provenance: work.path.provenance,
            }),
          ],
          work.path,
          context,
          completeWithDeny,
          schedule,
          statement.span,
        );
        break;
      }
      case "list":
        scheduleList(statement.statements, statement.operators, work.path, continueWork, schedule);
        break;
      case "unsupported": {
        const builtin = projectedBuiltinCommand(program.source, statement);
        if (builtin) {
          executeCommand(
            builtin,
            work.path,
            context,
            continueWork,
            completeWithDeny,
            schedule,
            true,
            work.inPipeline ?? false,
          );
          break;
        }
        context.recordPolicyEvent?.(
          projectExecutionGapEvent("unsupported-shell-statement", {
            environment: work.path.state.environment,
            span: statement.span,
            provenance: work.path.provenance,
            inPipeline: work.inPipeline ?? false,
            processEffect: work.path.processEffect,
          }),
        );
        if (isLoop(statement)) {
          scheduleUnsupportedLoop(statement, work.path, continueWork, schedule);
          break;
        }
        const tainted = addOutcome(
          withEnvironment(
            work.path,
            taintFrame(work.path.state.environment, { kind: "unsupported-syntax", span: statement.span }),
          ),
          indeterminate(statement.span),
        );
        scheduleNested(statement.statements, tainted, continueWork, schedule);
        break;
      }
    }
  }

  const terminal =
    denied ??
    limitFailure ??
    materializeOutcomeSummary(mergeOutcomeSummaries(completed.map((result) => result.outcome)));
  const state = completed[0]?.state.environment ?? initial.state.environment;
  return freeze({ kind: "result", state, outcome: terminal, span: programSpan(program) });
}

function executeCommand(
  command: BashCommand,
  input: Path,
  context: BashWalkContext,
  complete: (path: Path) => void,
  completeWithDeny: (path: Path) => void,
  schedule: (work: Work) => void,
  walkRetainedStatements = true,
  inPipeline = false,
): void {
  const span = input.sourceSpanOverride ?? command.span;
  if (walkRetainedStatements) {
    const retained = retainedStatements(command);
    if (retained.length > 0) {
      const preflightCommand = normalizeCommand(command, input.state.environment, input.sourceDerivedFromBinding);
      const definitelyFunction =
        resolveBashExecutionTarget(preflightCommand, input.state, "shell") === "shell-function";
      if (!definitelyFunction) {
        const preflight = context.preflightCommand(
          freeze<BashPreflightRequest>({
            command: preflightCommand,
            span,
            environment: input.state.environment,
            inPipeline,
            provenance: input.provenance,
            processEffect: input.processEffect,
            ...(context.recordPolicyEvent !== undefined ? { recordPolicyEvent: context.recordPolicyEvent } : {}),
            ...(context.cwd !== undefined ? { cwd: context.cwd } : {}),
            ...(context.executableFilesystem !== undefined
              ? { executableFilesystem: context.executableFilesystem }
              : {}),
          }),
        );
        if (preflight.kind === "deny") {
          recordInvocationEvent(
            preflightCommand,
            input,
            context,
            span,
            inPipeline,
            resolveBashExecutionTarget(preflightCommand, input.state, "shell"),
          );
          completeWithDeny(addOutcome(input, preflight));
          return;
        }
      }
      if (input.nestedScriptDepth + 1 > input.state.environment.budgets.nestedScriptDepth) {
        recordPathGap(context, input, "max-nested-script-depth", span, inPipeline);
        completeWithDeny(addOutcome(input, analysisFailure("max-nested-script-depth", span)));
        return;
      }
      const child = withEnvironment(
        input,
        pushSubshellFrame(input.state.environment),
        false,
        input.nestedScriptDepth + 1,
      );
      scheduleRetained(
        retained,
        child,
        assignmentContextFor(preflightCommand, input.assignmentContext),
        assignmentContextFor(preflightCommand, input.prefixAssignmentContext),
        command.words.length > 0,
        (finished) => {
          const nested = withEnvironment(
            input,
            input.state.environment,
            false,
            input.nestedScriptDepth,
            finished.outcome,
          );
          if (outcomeSummaryIsDeny(nested.outcome)) {
            completeWithDeny(nested);
            return;
          }
          executeCommand(command, nested, context, complete, completeWithDeny, schedule, false, inPipeline);
        },
        schedule,
      );
      return;
    }
  }
  const normalized = commandWithIo(
    normalizeCommand(command, input.state.environment, input.sourceDerivedFromBinding),
    input,
  );
  const redirect = analyzeSecretRedirectInvocation(normalized);
  if (redirect.kind === "deny") {
    recordInvocationEvent(
      normalized,
      input,
      context,
      span,
      inPipeline,
      resolveBashExecutionTarget(normalized, input.state, "shell"),
    );
    completeWithDeny(addOutcome(input, policyDeny(span, redirect.evidence)));
    return;
  }
  const readonlyAssignment = command.assignments.some(
    (assignment) => lookupBinding(input.state.environment, assignment.name).readonly,
  );
  if (readonlyAssignment) {
    recordInvocationEvent(
      normalized,
      input,
      context,
      span,
      inPipeline,
      resolveBashExecutionTarget(normalized, input.state, "shell"),
    );
    context.recordPolicyEvent?.(
      projectExecutionGapEvent("readonly-assignment", {
        environment: input.state.environment,
        span,
        provenance: input.provenance,
        inPipeline,
        processEffect: input.processEffect,
      }),
    );
    complete(addOutcome(input, indeterminate(span)));
    return;
  }
  if (!normalized.executable) {
    if (normalized.redirects.length > 0) {
      dispatchNormalized(
        normalized,
        input,
        context,
        completeWithDeny,
        schedule,
        span,
        normalized.assignmentPatch.environment,
        inPipeline,
      );
      return;
    }
    complete(
      withEnvironment(
        input,
        normalized.assignmentPatch.environment,
        false,
        input.nestedScriptDepth,
        input.outcome,
        appendWrites(input.writes, normalized.assignmentPatch.writes),
      ),
    );
    return;
  }
  if (normalized.executable.kind === "unknown") {
    recordInvocationEvent(normalized, input, context, span, inPipeline, "unresolved");
    complete(
      addOutcome(
        withEnvironment(input, endCommandOverlay(normalized.environment)),
        dynamicExecutableIndeterminate(span),
      ),
    );
    return;
  }

  executeNormalizedInvocation(normalized, input, context, completeWithDeny, schedule, span, inPipeline);
}

function executeNormalizedInvocation(
  normalized: NormalizedCommand,
  input: Path,
  context: BashWalkContext,
  completeWithDeny: (path: Path) => void,
  schedule: (work: Work) => void,
  span: SourceSpan,
  inPipeline: boolean,
  lookupDomain: BashLookupDomain = "shell",
): void {
  normalized = commandWithIo(normalized, input);
  span = input.sourceSpanOverride ?? span;
  if (!normalized.executable) {
    completeWithDeny(addOutcome(input, indeterminate(span)));
    return;
  }
  if (normalized.executable.kind === "unknown") {
    recordInvocationEvent(normalized, input, context, span, inPipeline, "unresolved");
    completeWithDeny(
      addOutcome(
        withEnvironment(input, endCommandOverlay(normalized.environment)),
        dynamicExecutableIndeterminate(span),
      ),
    );
    return;
  }

  const executionTarget = resolveBashExecutionTarget(normalized, input.state, lookupDomain);
  if (executionTarget === "shell-function") {
    // Policies need the resolved call as well as the function body to reject shadowed external commands.
    // The function body owns inherited redirect effects, so do not report them twice on this synthetic event.
    recordInvocationEvent({ ...normalized, redirects: [] }, input, context, span, inPipeline, executionTarget);
    const definitions = input.state.functionCandidates.get(normalized.executable.value)!;
    const shadowedEnv = normalized.executable.value === "env";
    if (shadowedEnv) {
      context.recordPolicyEvent?.(
        projectExecutionGapEvent("shadowed-env-function", {
          environment: input.state.environment,
          span,
          provenance: input.provenance,
          inPipeline,
          processEffect: input.processEffect,
        }),
      );
    }
    scheduleFunctionCall(
      definitions,
      span,
      normalized,
      shadowedEnv ? addOutcome(input, indeterminate(span)) : input,
      context,
      completeWithDeny,
      schedule,
      false,
      inPipeline,
    );
    return;
  }
  if (executionTarget === "unresolved" && input.state.functionCandidates.has(normalized.executable.value)) {
    const definitions = input.state.functionCandidates.get(normalized.executable.value)!;
    scheduleFunctionCall(definitions, span, normalized, input, context, completeWithDeny, schedule, true, inPipeline);
    return;
  }

  if (lookupDomain === "external-path") {
    dispatchNormalized(
      normalized,
      input,
      context,
      completeWithDeny,
      schedule,
      span,
      undefined,
      inPipeline,
      executionTarget,
    );
    return;
  }

  const specialBuiltin = isSpecialBuiltin(normalized.executable.value);
  const builtinEnvironment = specialBuiltin
    ? persistPrefixAssignments(input.state.environment, normalized)
    : input.state.environment;
  const builtin = transitionBuiltin(normalized, withShellEnvironment(input.state, builtinEnvironment), span);
  if (builtin.handled) {
    if (!builtin.dispatch) {
      if (normalized.redirects.length > 0 || input.inheritedRedirects.length > 0) {
        recordInvocationEvent(normalized, input, context, span, inPipeline, executionTarget);
      } else if (builtin.outcome && builtin.outcome.kind !== "safe") {
        context.recordPolicyEvent?.(
          projectExecutionGapEvent("unmodeled-builtin-transition", {
            environment: normalized.environment,
            span,
            provenance: input.provenance,
            inPipeline,
            processEffect: input.processEffect,
          }),
        );
      } else {
        context.recordPolicyEvent?.(
          projectExecutionGapEvent("modeled-builtin-transition", {
            environment: normalized.environment,
            span,
            provenance: input.provenance,
            inPipeline,
            processEffect: input.processEffect,
          }),
        );
      }
    }
    const returnsFromFunction = builtin.returned && input.functionDepth > 0;
    const next = returnsFromFunction
      ? withState(
          input,
          builtin.state,
          true,
          input.nestedScriptDepth,
          input.outcome,
          appendWrites(input.writes, builtin.writes),
        )
      : withState(
          input,
          builtin.state,
          false,
          input.nestedScriptDepth,
          input.outcome,
          appendWrites(input.writes, builtin.writes),
        );
    const transitioned = builtin.outcome ? addOutcome(next, builtin.outcome) : next;
    if (builtin.dispatch) {
      dispatchNormalized(
        normalized,
        transitioned,
        context,
        completeWithDeny,
        schedule,
        span,
        transitioned.state.environment,
        inPipeline,
        executionTarget,
      );
    } else {
      completeWithDeny(transitioned);
    }
    return;
  }

  if (isPossiblyStateMutatingBuiltin(normalized.executable.value)) {
    const tainted = isDirectoryChangingBuiltin(normalized.executable.value)
      ? withState(
          input,
          applyDirectoryChange(input.state, normalized),
          input.returned,
          input.nestedScriptDepth,
          input.outcome,
          appendWrites(input.writes, DIRECTORY_CHANGE_WRITES),
        )
      : withEnvironment(input, taintFrame(input.state.environment, { kind: "unmodelled-builtin", span }));
    dispatchNormalized(
      normalized,
      tainted,
      context,
      completeWithDeny,
      schedule,
      span,
      tainted.state.environment,
      inPipeline,
      executionTarget,
    );
    return;
  }

  if (isBuiltinShellRoute(normalized)) {
    const tainted = addOutcome(
      withEnvironment(input, taintFrame(input.state.environment, { kind: "builtin-shell-route", span })),
      indeterminate(span),
    );
    dispatchNormalized(
      normalized,
      tainted,
      context,
      completeWithDeny,
      schedule,
      span,
      tainted.state.environment,
      inPipeline,
      executionTarget,
    );
    return;
  }

  dispatchNormalized(
    normalized,
    input,
    context,
    completeWithDeny,
    schedule,
    span,
    undefined,
    inPipeline,
    executionTarget,
  );
}

function dispatchNormalized(
  command: NormalizedCommand,
  input: Path,
  context: BashWalkContext,
  complete: (path: Path) => void,
  schedule: (work: Work) => void,
  span: SourceSpan,
  nextEnvironment = endCommandOverlay(command.environment),
  inPipeline = false,
  executionTarget: BashExecutionTargetKind = resolveBashExecutionTarget(command, input.state, "shell"),
): void {
  span = input.sourceSpanOverride ?? span;
  const request = freeze<BashDispatchRequest>({
    command,
    span,
    environment: input.state.environment,
    functionDepth: input.functionDepth,
    nestedScriptDepth: input.nestedScriptDepth,
    inPipeline,
    provenance: input.provenance,
    processEffect: input.processEffect,
    assignmentContext: input.assignmentContext,
    prefixAssignmentContext: input.prefixAssignmentContext,
    executionTarget,
    ...((command.cwd ?? input.state.cwd) ? { cwd: command.cwd ?? input.state.cwd! } : {}),
    ...(context.executableFilesystem !== undefined ? { executableFilesystem: context.executableFilesystem } : {}),
    ...(context.recordPolicyEvent !== undefined ? { recordPolicyEvent: context.recordPolicyEvent } : {}),
    continueWithSource: (source, environment, options = {}) =>
      freeze<BashDispatchResult>({
        outcome: safe(),
        children: Object.freeze([
          freeze<BashChildExecution>({
            target: freeze<BashExecutionTarget>({
              kind: "source",
              source,
              dialect: "bash",
              sourceDerivedFromBinding: input.sourceDerivedFromBinding || options.sourceDerivedFromBinding === true,
              ...(options.newShell ? { newShell: options.newShell } : {}),
            }),
            processEffect: options.processEffect ?? "spawn-and-wait",
            environment: environment ?? command.environment,
            functionDepth: input.functionDepth,
            nestedScriptDepth: input.nestedScriptDepth + 1,
            inPipeline,
            isolate: options.isolate ?? true,
            environmentExplicit: environment !== undefined,
            provenance: childProvenance(input.provenance, options),
          }),
        ]),
      }),
    continueWithInvocation: (words, environment, options = {}) => {
      const childEnvironment = environment ?? command.environment;
      return freeze<BashDispatchResult>({
        outcome: safe(),
        children: Object.freeze([
          freeze<BashChildExecution>({
            target: freeze<BashExecutionTarget>({
              kind: "invocation",
              command: normalizedInvocation(words, childEnvironment),
              lookupDomain: options.lookupDomain ?? "external-path",
            }),
            processEffect: options.processEffect ?? "exec-replace",
            environment: childEnvironment,
            functionDepth: input.functionDepth,
            nestedScriptDepth: input.nestedScriptDepth,
            inPipeline,
            isolate: options.isolate ?? true,
            environmentExplicit: environment !== undefined,
            provenance: childProvenance(input.provenance, options),
          }),
        ]),
      });
    },
    continueWithOpaque: (reason, environment, options = {}) => {
      const childEnvironment = environment ?? command.environment;
      return freeze<BashDispatchResult>({
        outcome: safe(),
        children: Object.freeze([
          freeze<BashChildExecution>({
            target: freeze<BashExecutionTarget>({ kind: "opaque", reason }),
            processEffect: options.processEffect ?? "unknown",
            environment: childEnvironment,
            functionDepth: input.functionDepth,
            nestedScriptDepth: input.nestedScriptDepth,
            inPipeline,
            isolate: options.isolate ?? true,
            environmentExplicit: environment !== undefined,
            provenance: childProvenance(input.provenance, options),
          }),
        ]),
      });
    },
  });
  const result = normalizeDispatchResult(context.dispatchCommand(request));
  const outcome = hasUnknownOperand(command) ? strongestOutcome([result.outcome, indeterminate(span)]) : result.outcome;
  const next = addOutcome(withEnvironment(input, nextEnvironment), outcome);
  scheduleChildExecutions(
    result.children ?? [],
    withRedirectContext(
      withAssignmentContext(
        next,
        assignmentContextFor(command, input.assignmentContext),
        assignmentContextFor(command, input.prefixAssignmentContext),
      ),
      command,
    ),
    context,
    (finished) =>
      complete(
        freeze({
          ...finished,
          io: input.io,
          inheritedRedirects: input.inheritedRedirects,
          assignmentContext: input.assignmentContext,
          prefixAssignmentContext: input.prefixAssignmentContext,
        }),
      ),
    schedule,
    span,
  );
}

function scheduleChildExecutions(
  children: readonly BashChildExecution[],
  next: Path,
  context: BashWalkContext,
  complete: (path: Path) => void,
  schedule: (work: Work) => void,
  span: SourceSpan,
): void {
  if (children.length === 0) {
    complete(next);
    return;
  }

  let remaining = children.length;
  let settled = false;
  const completed: Array<{ readonly path: Path; readonly isolate: boolean }> = [];
  const finishChildren = (): void => {
    if (settled) {
      return;
    }
    settled = true;
    const outcome = mergeOutcomeSummaries(completed.map(({ path }) => path.outcome));
    const state = completeShellState(
      next.state,
      completed.map(({ path, isolate }) => ({
        state: path.state,
        writes: path.writes,
        scope: isolate ? "subshell" : "current",
      })),
    );
    complete(withState(next, state, false, next.nestedScriptDepth, outcome));
  };
  for (let index = children.length - 1; index >= 0; index--) {
    const childExecution = children[index]!;
    if (!childExecution.isolate && childExecution.environmentExplicit) {
      completed.push({ path: addOutcome(next, indeterminate(span)), isolate: false });
      remaining--;
      continue;
    }
    if (childExecution.nestedScriptDepth > childExecution.environment.budgets.nestedScriptDepth) {
      context.recordPolicyEvent?.(
        projectExecutionGapEvent("max-nested-script-depth", {
          environment: childExecution.environment,
          span,
          provenance: childExecution.provenance,
          inPipeline: childExecution.inPipeline,
          processEffect: childExecution.processEffect,
        }),
      );
      completed.push({
        path: addOutcome(next, analysisFailure("max-nested-script-depth", span)),
        isolate: childExecution.isolate,
      });
      remaining--;
      continue;
    }
    const childEnvironment = childExecution.isolate
      ? pushSubshellFrame(childExecution.environment)
      : childExecution.environment;
    const newShell = childExecution.target.kind === "source" ? childExecution.target.newShell : undefined;
    const imported =
      newShell === "bash" ? importBashFunctions(context.parser, childEnvironment, next.state) : undefined;
    if (imported?.invalid) {
      context.recordPolicyEvent?.(
        projectExecutionGapEvent("invalid-imported-bash-function", {
          environment: childEnvironment,
          span,
          provenance: childExecution.provenance,
          inPipeline: childExecution.inPipeline,
          processEffect: childExecution.processEffect,
        }),
      );
    }
    let child = withSourceBindingProvenance(
      withExecutionProvenance(
        withProcessEffect(
          resetWrites(withEnvironment(next, childEnvironment, false, childExecution.nestedScriptDepth)),
          childExecution.processEffect,
        ),
        childExecution.provenance,
      ),
      childExecution.target.kind === "source" && childExecution.target.sourceDerivedFromBinding,
    );
    if (newShell) {
      child = withState(
        child,
        initialShellState(childEnvironment, imported?.definitions, child.state.cwd, child.state.cwdUncertain),
        false,
        child.nestedScriptDepth,
        imported?.invalid ? appendOutcomeSummary(child.outcome, indeterminate(span)) : child.outcome,
      );
    }
    const finishChild = (finished: Path): void => {
      if (settled) {
        return;
      }
      if (outcomeSummaryIsDeny(finished.outcome)) {
        settled = true;
        complete(finished);
        return;
      }
      completed.push({ path: finished, isolate: childExecution.isolate });
      remaining--;
      if (remaining !== 0) {
        return;
      }
      finishChildren();
    };
    switch (childExecution.target.kind) {
      case "invocation":
        schedule({
          kind: "invocation",
          command: childExecution.target.command,
          lookupDomain: childExecution.target.lookupDomain,
          path: child,
          complete: finishChild,
          span,
          inPipeline: childExecution.inPipeline,
        });
        break;
      case "source": {
        const parsed = context.parser.parse(childExecution.target.source);
        if (parsed.kind === "parse-failure") {
          context.recordPolicyEvent?.(
            projectExecutionGapEvent("source-parse-failure", {
              environment: childExecution.environment,
              span,
              provenance: childExecution.provenance,
              inPipeline: childExecution.inPipeline,
              processEffect: childExecution.processEffect,
            }),
          );
          scheduleNested(
            parsed.program.statements,
            child,
            (finished) => finishChild(addOutcome(finished, failure(parsed.span))),
            schedule,
            childExecution.inPipeline,
          );
        } else {
          scheduleNested(parsed.statements, child, finishChild, schedule, childExecution.inPipeline);
        }
        break;
      }
      case "statements":
        scheduleNested(childExecution.target.statements, child, finishChild, schedule, childExecution.inPipeline);
        break;
      case "opaque":
        finishChild(
          addOutcome(
            childExecution.isolate
              ? child
              : withState(child, taintShellState(child.state, { kind: "opaque-current-scope-execution", span })),
            failure(span),
          ),
        );
        break;
    }
  }
  if (remaining === 0) {
    finishChildren();
  }
}

function isPossiblyStateMutatingBuiltin(executable: string): boolean {
  return [
    "alias",
    "cd",
    "compgen",
    "complete",
    "declare",
    "dirs",
    "disown",
    "enable",
    "fc",
    "getopts",
    "history",
    "jobs",
    "let",
    "mapfile",
    "popd",
    "printf",
    "pushd",
    "readarray",
    "set",
    "shift",
    "trap",
    "typeset",
    "ulimit",
    "umask",
    "unalias",
    "wait",
  ].includes(executable);
}

function isDirectoryChangingBuiltin(executable: string): boolean {
  return executable === "cd" || executable === "pushd" || executable === "popd";
}

/** Names cd rewrites; tracking them lets branch joins keep `PWD` conservative. */
const DIRECTORY_CHANGE_WRITES: readonly string[] = Object.freeze(["PWD", "OLDPWD"]);

/** Only `cd`, `pushd`, and `popd` can move the shell, so only they track cwd. */
const DIRECTORY_GRAMMARS: Readonly<Record<string, OptionGrammar>> = Object.freeze({
  cd: directoryGrammar(["L", "P", "e", "@"]),
  pushd: directoryGrammar(["n", "L", "P"]),
  popd: directoryGrammar(["n", "L", "P"]),
});

function directoryGrammar(letters: readonly string[]): OptionGrammar {
  return Object.freeze({
    longResolution: "exact",
    options: Object.freeze(
      letters.map((letter) => Object.freeze({ id: letter, short: Object.freeze([letter]), value: "none" as const })),
    ),
  });
}

/**
 * Resolves a directory-changing builtin without weakening variable or function
 * bindings. A determinate destination (an absolute target, an absolute HOME, or
 * a relative target from a known cwd under an empty CDPATH) keeps command
 * resolution trustworthy; anything the walker cannot name (unknown operand, a
 * non-empty CDPATH, an unknown starting cwd, stack rotation, or ambiguous
 * options) marks cwd-dependent resolution uncertain so it fails closed.
 */
function applyDirectoryChange(state: BashShellState, command: NormalizedCommand): BashShellState {
  const executable = command.executable;
  if (!executable || executable.kind !== "known") {
    return withDirectoryChange(state, false);
  }
  const parsed = scanOptions(command.argv, DIRECTORY_GRAMMARS[executable.value]!);
  if (parsed.kind === "failure") {
    return withDirectoryChange(state, false);
  }
  // `pushd -n` and `popd -n` only edit the directory stack.
  if (parsed.options.some((option) => option.id === "n")) {
    return state;
  }
  if (executable.value === "popd") {
    return withDirectoryChange(state, false);
  }

  const operand = command.argv[parsed.operandIndex];
  if (!operand) {
    // Bare `cd` selects HOME; bare `pushd` rotates the stack.
    return withDirectoryChange(state, executable.value === "cd" && homeIsAbsolute(state));
  }
  if (parsed.operandIndex + 1 < command.argv.length) {
    return withDirectoryChange(state, false);
  }
  if (operand.kind !== "known") {
    return withDirectoryChange(state, false);
  }
  return withDirectoryChange(state, directoryTargetDeterminate(state, executable.value, operand.value));
}

function homeIsAbsolute(state: BashShellState): boolean {
  const home = lookupBinding(state.environment, "HOME");
  return home.value.kind === "known" && home.value.value.startsWith("/");
}

function directoryTargetDeterminate(state: BashShellState, executable: string, target: string): boolean {
  if (target === "-") {
    return false;
  }
  if (executable === "pushd" && (target.startsWith("+") || target.startsWith("-"))) {
    return false;
  }
  if (target.startsWith("/")) {
    return true;
  }
  // A relative target is only nameable from a cwd we already know and a CDPATH
  // that cannot redirect it.
  return state.cwd !== null && cdpathDefinitelyEmpty(state.environment);
}

/** A non-empty CDPATH entry can redirect a relative target away from cwd. */
function cdpathDefinitelyEmpty(environment: Environment): boolean {
  const binding = lookupBinding(environment, "CDPATH");
  if (binding.value.kind === "known") {
    return binding.value.value.split(":").every((entry) => entry === "");
  }
  if (binding.value.kind === "unset") {
    return hasBinding(environment, "CDPATH") || environment.missingBindings === "unset";
  }
  return false;
}

function isBuiltinShellRoute(command: NormalizedCommand): boolean {
  if (command.executable?.kind !== "known" || command.executable.value !== "builtin") {
    return false;
  }
  const target =
    command.argv[0]?.kind === "known" && command.argv[0].value === "--" ? command.argv[1] : command.argv[0];
  return target?.kind === "known" && ["builtin", "command", "eval", "exec", "source", "."].includes(target.value);
}

function normalizeDispatchResult(result: BashDispatchResult): {
  readonly outcome: Outcome;
  readonly children?: readonly BashChildExecution[];
} {
  return "kind" in result ? { outcome: result } : result;
}

function hasUnknownOperand(command: NormalizedCommand): boolean {
  return (
    command.argv.some((argument) => argument.kind === "unknown") ||
    command.redirects.some((redirect) => redirect.target?.kind === "unknown")
  );
}

function isSpecialBuiltin(executable: string): boolean {
  return [".", "eval", "export", "readonly", "return", "source", "unset"].includes(executable);
}

function persistPrefixAssignments(environment: Environment, normalized: NormalizedCommand): Environment {
  let persistent = environment;
  for (const name of normalized.assignmentPatch.writes) {
    persistent = assignBinding(persistent, name, lookupBinding(normalized.environment, name).value);
  }
  return persistent;
}

function scheduleFunctionCall(
  definitions: readonly BashFunction[],
  span: SourceSpan,
  normalized: NormalizedCommand,
  input: Path,
  context: BashWalkContext,
  complete: (path: Path) => void,
  schedule: (work: Work) => void,
  mayResolveExternally: boolean,
  inPipeline: boolean,
): void {
  if (normalized.redirects.length > 0) {
    recordInvocationEvent({ ...normalized, executable: null, argv: [] }, input, context, span, inPipeline, "builtin");
  }
  const callerIo = input.io;
  const callerRedirects = input.inheritedRedirects;
  const callerAssignments = input.assignmentContext;
  const callerPrefixes = input.prefixAssignmentContext;
  const finishCall = (finished: Path): void =>
    complete(withAssignmentContext(finished, callerAssignments, callerPrefixes));
  input = withRedirectContext(
    withAssignmentContext(
      input,
      assignmentContextFor(normalized, callerAssignments),
      assignmentContextFor(normalized, callerPrefixes),
    ),
    normalized,
  );
  if (mayResolveExternally) {
    context.recordPolicyEvent?.(
      projectExecutionGapEvent("ambiguous-shell-function", {
        environment: input.state.environment,
        span,
        provenance: input.provenance,
        inPipeline: false,
        processEffect: input.processEffect,
      }),
    );
    finishCall(
      addOutcome(
        withEnvironment(input, taintFrame(input.state.environment, { kind: "branch-function-absence", span })),
        indeterminate(span),
      ),
    );
  }
  for (let index = definitions.length - 1; index >= 0; index--) {
    const definition = definitions[index]!;
    let frame = pushFunctionFrame(input.state.environment);
    for (const name of normalized.assignmentPatch.writes) {
      frame = assignLocalBinding(frame, name, lookupBinding(normalized.environment, name).value);
      frame = setExported(frame, name, lookupBinding(normalized.environment, name).exported);
    }
    normalized.argv.forEach((argument, argumentIndex) => {
      frame = assignLocalBinding(
        frame,
        String(argumentIndex + 1),
        argument.kind === "known"
          ? known(argument.value)
          : unknown({ kind: argument.reason.kind, span: argument.reason.span }),
      );
    });
    const imported = isImportedBashFunction(definition);
    const called = withSourceSpanOverride(
      imported
        ? withExecutionProvenance(
            withEnvironment(
              input,
              frame,
              false,
              input.nestedScriptDepth,
              input.outcome,
              input.writes,
              input.functionDepth + 1,
            ),
            freeze({ route: freeze([...input.provenance.route, "imported-function" as const]) }),
          )
        : withEnvironment(
            input,
            frame,
            false,
            input.nestedScriptDepth,
            input.outcome,
            input.writes,
            input.functionDepth + 1,
          ),
      imported ? (input.sourceSpanOverride ?? span) : input.sourceSpanOverride,
    );
    if (called.functionDepth > called.state.environment.budgets.functionDepth) {
      recordPathGap(context, called, "max-function-depth", span, false);
      finishCall(addOutcome(called, analysisFailure("max-function-depth", span)));
      continue;
    }
    const body =
      (definition.redirects?.length ?? 0) > 0
        ? {
            ...definition.body,
            redirects: [
              ...(definition.body.kind === "command" ? definition.body.redirects : (definition.body.redirects ?? [])),
              ...definition.redirects!,
            ],
          }
        : definition.body;
    scheduleNested(
      [body],
      called,
      (finished) =>
        finishCall(
          freeze({
            ...withSourceSpanOverride(
              withExecutionProvenance(
                withEnvironment(
                  finished,
                  returnFromFunctionFrame(finished.state.environment),
                  false,
                  input.nestedScriptDepth,
                ),
                input.provenance,
              ),
              input.sourceSpanOverride,
            ),
            io: callerIo,
            inheritedRedirects: callerRedirects,
          }),
        ),
      schedule,
      inPipeline,
    );
  }
}

function scheduleNested(
  statements: readonly BashStatement[],
  input: Path,
  complete: (path: Path) => void,
  schedule: (work: Work) => void,
  inPipeline = false,
): void {
  schedule({ kind: "statements", statements, index: 0, path: input, complete, inPipeline });
}

function scheduleRetained(
  retained: readonly RetainedStatement[],
  input: Path,
  assignmentContext: Readonly<Record<string, BindingValue>>,
  prefixAssignmentContext: Readonly<Record<string, BindingValue>>,
  hasExecutable: boolean,
  complete: (path: Path) => void,
  schedule: (work: Work) => void,
  inPipeline = false,
): void {
  const advance = (index: number, current: Path): void => {
    const next = retained[index];
    if (!next) {
      complete(current);
      return;
    }
    const prefixes = { ...prefixAssignmentContext };
    if (!hasExecutable && next.captureName && !Object.hasOwn(current.prefixAssignmentContext, next.captureName)) {
      delete prefixes[next.captureName];
    }
    const child = withAssignmentContext(current, assignmentContext, freeze(prefixes));
    scheduleNested(
      [next.statement],
      child,
      (finished) =>
        advance(index + 1, withAssignmentContext(finished, current.assignmentContext, current.prefixAssignmentContext)),
      schedule,
      inPipeline,
    );
  };
  advance(0, input);
}

function schedulePipeline(
  statements: readonly BashStatement[],
  input: Path,
  complete: (path: Path) => void,
  schedule: (work: Work) => void,
  span: SourceSpan,
  context: BashWalkContext,
): void {
  if (statements.length === 0) {
    complete(input);
    return;
  }
  if (input.nestedScriptDepth + 1 > input.state.environment.budgets.nestedScriptDepth) {
    recordPathGap(context, input, "max-nested-script-depth", span, false);
    complete(addOutcome(input, analysisFailure("max-nested-script-depth", span)));
    return;
  }
  let remaining = statements.length;
  const outcomes: OutcomeSummary[] = [];
  for (let index = statements.length - 1; index >= 0; index--) {
    const child = freeze({
      ...withEnvironment(input, pushSubshellFrame(input.state.environment), false, input.nestedScriptDepth + 1),
      io: freeze({
        ...input.io,
        ...(index > 0 ? { 0: freeze({ kind: "pipeline" as const }) } : {}),
        ...(index < statements.length - 1 ? { 1: freeze({ kind: "pipeline" as const }) } : {}),
      }),
    });
    scheduleNested(
      [statements[index]!],
      child,
      (finished) => {
        outcomes.push(finished.outcome);
        remaining--;
        if (remaining === 0) {
          complete(
            withEnvironment(
              input,
              input.state.environment,
              false,
              input.nestedScriptDepth,
              mergeOutcomeSummaries(outcomes),
            ),
          );
        }
      },
      schedule,
      true,
    );
  }
}

/** Unsupported loops may run zero, once, or repeatedly; never collapse them to one write path. */
function scheduleUnsupportedLoop(
  statement: Extract<BashStatement, { kind: "unsupported" }>,
  input: Path,
  complete: (path: Path) => void,
  schedule: (work: Work) => void,
): void {
  const checkpoint = forkShellState(input.state);
  const zero = resetWrites(addOutcome(input, indeterminate(statement.span)));
  const branches: Path[] = [zero];
  const finish = (branch: Path): void => {
    branches.push(branch);
    if (branches.length !== 3) {
      return;
    }
    const merged = joinShellStates(
      checkpoint,
      branches.map((item) => ({ state: item.state, writes: item.writes })),
    );
    complete(
      withState(
        input,
        merged,
        false,
        input.nestedScriptDepth,
        mergeOutcomeSummaries(branches.map((item) => item.outcome)),
      ),
    );
  };
  const body = resetWrites(
    addOutcome(
      withEnvironment(input, taintFrame(input.state.environment, { kind: "unsupported-loop", span: statement.span })),
      indeterminate(statement.span),
    ),
  );
  scheduleNested(statement.statements, body, finish, schedule);
  scheduleNested([...statement.statements, ...statement.statements], body, finish, schedule);
}

function isLoop(statement: Extract<BashStatement, { kind: "unsupported" }>): boolean {
  return /(?:for|while|until).*statement/.test(statement.reason);
}

function scheduleIf(
  statement: Extract<BashStatement, { kind: "if" }>,
  input: Path,
  complete: (path: Path) => void,
  schedule: (work: Work) => void,
): void {
  scheduleNested(
    statement.condition,
    input,
    (condition) => {
      if (condition.returned) {
        complete(condition);
        return;
      }
      const checkpoint = forkShellState(condition.state);
      const branches = [statement.consequent, statement.alternate];
      const finished: Path[] = [];
      for (let index = branches.length - 1; index >= 0; index--) {
        scheduleNested(
          branches[index]!,
          resetWrites(condition),
          (branch) => {
            finished.push(branch);
            if (finished.length !== branches.length) {
              return;
            }
            const merged = joinShellStates(
              checkpoint,
              finished.map((item) => ({ state: item.state, writes: item.writes })),
            );
            const joined = withState(
              condition,
              merged,
              finished.every((item) => item.returned),
              condition.nestedScriptDepth,
              mergeOutcomeSummaries(finished.map((item) => item.outcome)),
            );
            complete(joined);
          },
          schedule,
        );
      }
    },
    schedule,
  );
}

function scheduleList(
  statements: readonly BashStatement[],
  operators: readonly ("&&" | "||")[],
  input: Path,
  complete: (path: Path) => void,
  schedule: (work: Work) => void,
): void {
  const advance = (index: number, current: Path): void => {
    if (current.returned || index >= statements.length) {
      complete(current);
      return;
    }
    scheduleNested(
      [statements[index]!],
      current,
      (finished) => {
        const operator = operators[index];
        if (!operator || finished.returned) {
          advance(index + 1, finished);
          return;
        }
        // A command's status is not statically known, so both the short-circuit
        // and continuing paths remain reachable for authorization analysis.
        advance(index + 1, finished);
        complete(finished);
      },
      schedule,
    );
  };
  advance(0, input);
}

function path(
  state: BashShellState,
  outcome: OutcomeSummary,
  writes: ReadonlySet<string>,
  functionDepth: number,
  nestedScriptDepth: number,
  returned: boolean,
  sourceDerivedFromBinding: boolean,
  provenance: BashExecutionProvenance,
  processEffect: ProcessEffect,
  sourceSpanOverride?: SourceSpan,
): Path {
  return freeze({
    state,
    outcome,
    writes,
    functionDepth,
    nestedScriptDepth,
    returned,
    sourceDerivedFromBinding,
    provenance,
    processEffect,
    ...(sourceSpanOverride ? { sourceSpanOverride } : {}),
    io: inheritedBashIo(),
    inheritedRedirects: freeze([]),
    assignmentContext: freeze({}),
    prefixAssignmentContext: freeze({}),
  });
}

function withEnvironment(
  input: Path,
  environment: Environment,
  returned = input.returned,
  nestedScriptDepth = input.nestedScriptDepth,
  outcome = input.outcome,
  writes: ReadonlySet<string> = input.writes,
  functionDepth = input.functionDepth,
): Path {
  return withState(
    input,
    withShellEnvironment(input.state, environment),
    returned,
    nestedScriptDepth,
    outcome,
    writes,
    functionDepth,
  );
}

function withState(
  input: Path,
  state: BashShellState,
  returned = input.returned,
  nestedScriptDepth = input.nestedScriptDepth,
  outcome = input.outcome,
  writes: ReadonlySet<string> = input.writes,
  functionDepth = input.functionDepth,
): Path {
  return freeze({ ...input, state, outcome, writes, functionDepth, nestedScriptDepth, returned });
}

function withFunction(input: Path, definition: BashFunction): Path {
  if (input.sourceSpanOverride) {
    markImportedBashFunction(definition);
  }
  return withState(input, defineShellFunction(input.state, definition));
}

function resetWrites(input: Path): Path {
  return freeze({ ...input, writes: new Set<string>() });
}

function appendWrites(
  existing: ReadonlySet<string>,
  next: ReadonlySet<string> | readonly string[],
): ReadonlySet<string> {
  return new Set([...existing, ...next]);
}

function addOutcome(input: Path, outcome: Outcome): Path {
  return freeze({ ...input, outcome: appendOutcomeSummary(input.outcome, outcome) });
}

function withSourceBindingProvenance(input: Path, sourceDerivedFromBinding: boolean): Path {
  return freeze({ ...input, sourceDerivedFromBinding });
}

function withExecutionProvenance(input: Path, provenance: BashExecutionProvenance): Path {
  return freeze({ ...input, provenance });
}

function withProcessEffect(input: Path, processEffect: ProcessEffect): Path {
  return freeze({ ...input, processEffect });
}

function withSourceSpanOverride(input: Path, sourceSpanOverride?: SourceSpan): Path {
  if (sourceSpanOverride !== undefined) {
    return freeze({ ...input, sourceSpanOverride });
  }
  const { sourceSpanOverride: _, ...withoutSourceSpanOverride } = input;
  return freeze(withoutSourceSpanOverride);
}

function withAssignmentContext(
  input: Path,
  assignmentContext: Readonly<Record<string, BindingValue>>,
  prefixAssignmentContext: Readonly<Record<string, BindingValue>>,
): Path {
  return freeze({ ...input, assignmentContext, prefixAssignmentContext });
}

function assignmentContextFor(
  command: NormalizedCommand,
  parent: Readonly<Record<string, BindingValue>>,
): Readonly<Record<string, BindingValue>> {
  if (command.assignmentPatch.writes.size === 0) {
    return parent;
  }
  return freeze({
    ...parent,
    ...Object.fromEntries(
      [...command.assignmentPatch.writes].map((name) => [
        name,
        lookupBinding(command.assignmentPatch.environment, name).value,
      ]),
    ),
  });
}

function recordInvocationEvent(
  command: NormalizedCommand,
  input: Path,
  context: BashWalkContext,
  span: SourceSpan,
  inPipeline: boolean,
  executionTarget: BashExecutionTargetKind = resolveBashExecutionTarget(command, input.state, "shell"),
): void {
  const event = projectInvocationEvent(commandWithIo(command, input), {
    environment: command.environment,
    span: input.sourceSpanOverride ?? span,
    provenance: input.provenance,
    inPipeline,
    processEffect: input.processEffect,
    assignments: input.assignmentContext,
    prefixAssignments: input.prefixAssignmentContext,
    ...(input.state.cwd !== null ? { cwd: input.state.cwd } : {}),
    ...(context.executableFilesystem !== undefined ? { executableFilesystem: context.executableFilesystem } : {}),
    executionTarget,
  });
  context.recordPolicyEvent?.(event);
}

function recordPathGap(
  context: BashWalkContext,
  path: Path,
  reason: AnalysisBudget,
  span: SourceSpan,
  inPipeline: boolean,
): void {
  context.recordPolicyEvent?.(
    projectExecutionGapEvent(reason, {
      environment: path.state.environment,
      span: path.sourceSpanOverride ?? span,
      provenance: path.provenance,
      inPipeline,
      processEffect: path.processEffect,
    }),
  );
}

function recordWorkGap(context: BashWalkContext, work: Work, reason: AnalysisBudget, span: SourceSpan): void {
  recordPathGap(
    context,
    work.path,
    reason,
    span,
    work.kind === "invocation" ? work.inPipeline : (work.inPipeline ?? false),
  );
}

function childProvenance(parent: BashExecutionProvenance, options: BashChildExecutionOptions): BashExecutionProvenance {
  const scriptRoute = options.route === "eval" || options.route === "shell-command";
  const route: BashExecutionRoute[] = [
    ...parent.route,
    ...(options.route ? [options.route] : []),
    ...(scriptRoute && options.sourceDerivedFromBinding ? ["binding-derived-script" as const] : []),
  ];
  return freeze({ route: Object.freeze(route) });
}

function programSpan(program: BashProgram): SourceSpan {
  return Object.freeze({ start: 0, end: program.source.length });
}

function statementSpan(work: Work): SourceSpan | undefined {
  return work.kind === "invocation" ? work.span : work.statements[work.index]?.span;
}

/** Finds command substitutions and retained unsupported syntax in source order. */
function retainedStatements(command: BashCommand): readonly RetainedStatement[] {
  const ordered: Array<RetainedStatement & { readonly index: number }> = [];
  let index = 0;
  const collect = (word: BashWord, captureName?: string): void => {
    switch (word.kind) {
      case "command-substitution":
      case "expansion":
      case "unsupported-word":
        for (const statement of word.statements) {
          ordered.push({ statement, index: index++, ...(captureName ? { captureName } : {}) });
        }
        break;
      case "concatenation":
        for (const part of word.parts) {
          collect(part, captureName);
        }
        break;
      case "word":
        break;
    }
  };
  for (const assignment of command.assignments) {
    if (assignment.value) {
      collect(assignment.value, assignment.name);
    }
  }
  for (const word of command.words) {
    collect(word);
  }
  for (const redirect of command.redirects) {
    for (const word of redirect.words) {
      collect(word);
    }
  }
  return ordered
    .sort((left, right) => left.statement.span.start - right.statement.span.start || left.index - right.index)
    .map(({ statement, captureName }) => ({ statement, ...(captureName ? { captureName } : {}) }));
}

function retainedRedirectStatements(statement: Exclude<BashStatement, BashCommand>): readonly BashStatement[] {
  const redirects = "redirects" in statement ? statement.redirects : undefined;
  if (!redirects) {
    return Object.freeze([]);
  }
  const ordered: Array<{ readonly statement: BashStatement; readonly index: number }> = [];
  let index = 0;
  const collect = (word: BashWord): void => {
    switch (word.kind) {
      case "command-substitution":
      case "expansion":
      case "unsupported-word":
        for (const nested of word.statements) {
          ordered.push({ statement: nested, index: index++ });
        }
        break;
      case "concatenation":
        for (const part of word.parts) {
          collect(part);
        }
        break;
      case "word":
        break;
    }
  };
  for (const redirect of redirects) {
    for (const word of redirect.words) {
      collect(word);
    }
  }
  return ordered
    .sort((left, right) => left.statement.span.start - right.statement.span.start || left.index - right.index)
    .map(({ statement: nested }) => nested);
}

/** Normalize compound redirects into executable-less invocation events. */
function statementRedirectInvocation(
  statement: Exclude<BashStatement, BashCommand>,
  environment: Environment,
): NormalizedCommand | undefined {
  if (!("redirects" in statement) || !statement.redirects || statement.redirects.length === 0) {
    return undefined;
  }
  return {
    executable: null,
    argv: [],
    redirects: statement.redirects.map((redirect) => normalizeRedirect(redirect, environment)),
    environment,
    assignmentPatch: { environment, writes: new Set() },
  };
}

function commandWithIo(command: NormalizedCommand, input: Path): NormalizedCommand {
  return freeze<NormalizedCommand>({
    ...command,
    io: command.io ?? redirectBashIo(input.io, command.redirects, input.state.cwd),
    inheritedRedirects: command.inheritedRedirects ?? input.inheritedRedirects,
    cwd: command.cwd === undefined ? input.state.cwd : command.cwd,
  });
}

function withRedirectContext(input: Path, command: NormalizedCommand): Path {
  return freeze<Path>({
    ...input,
    io: command.io ?? redirectBashIo(input.io, command.redirects, input.state.cwd),
    inheritedRedirects: freeze([...input.inheritedRedirects, ...command.redirects]),
  });
}

/**
 * tree-sitter-bash currently projects declaration and unset commands as
 * unsupported nodes. Their bounded, stateful forms are still recognizable from
 * the immutable source span, so Task 5 reconstitutes only those commands for
 * the dedicated builtin transition layer.
 */
function projectedBuiltinCommand(
  source: string,
  statement: Extract<BashStatement, { kind: "unsupported" }>,
): BashCommand | undefined {
  if (!statement.reason.includes("declaration_command") && !statement.reason.includes("unset_command")) {
    return undefined;
  }
  const text = source.slice(statement.span.start, statement.span.end);
  const words = splitWords(text, statement.span.start);
  const executable = words[0];
  if (
    !executable ||
    executable.kind !== "word" ||
    !["local", "export", "readonly", "unset"].includes(executable.text)
  ) {
    return undefined;
  }
  return freeze<BashCommand>({
    kind: "command",
    assignments: Object.freeze([]),
    words: Object.freeze(words),
    redirects: Object.freeze([...(statement.redirects ?? [])]),
    span: statement.span,
  });
}

function splitWords(text: string, offset: number): BashWord[] {
  const words: BashWord[] = [];
  let start = -1;
  let quote: "single" | "double" | undefined;
  let escaped = false;
  const finish = (end: number): void => {
    if (start < 0) {
      return;
    }
    words.push(
      freeze({ kind: "word", text: text.slice(start, end), span: { start: offset + start, end: offset + end } }),
    );
    start = -1;
  };
  for (let index = 0; index < text.length; index++) {
    const character = text[index]!;
    if (start < 0 && /\s/.test(character)) {
      continue;
    }
    if (start < 0) {
      start = index;
    }
    if (escaped) {
      escaped = false;
      continue;
    }
    if (character === "\\" && quote !== "single") {
      escaped = true;
      continue;
    }
    if (character === "'" && quote !== "double") {
      quote = quote === "single" ? undefined : "single";
    } else if (character === '"' && quote !== "single") {
      quote = quote === "double" ? undefined : "double";
    } else if (!quote && /\s/.test(character)) {
      finish(index);
    }
  }
  finish(text.length);
  return words;
}

function freeze<T extends object>(value: T): T {
  return Object.freeze(value);
}
