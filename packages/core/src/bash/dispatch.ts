import { projectExecutionGapEvent, projectInvocationEvent } from "../policy/events.js";
import { basename } from "../shell.js";
import type { SourceSpan } from "./cst.js";
import type { NormalizedCommand } from "./expand.js";
import { structuralHandlers, unknownStructuralHandler } from "./handlers/registry.js";
import { indeterminate, type Outcome, policyDeny, safe, strongestOutcome } from "./outcome.js";
import { analyzeSecretRedirectInvocation } from "./policies/secrets.js";
import { isBashBuiltin } from "./resolution.js";
import type {
  BashChildExecution,
  BashDispatchRequest,
  BashDispatchResult,
  BashPreflightRequest,
  BashPreflightResult,
} from "./walker.js";

export interface InvocationCursor {
  readonly invocation: NormalizedCommand;
}

export interface StructuralDispatchContext {
  readonly environment: BashDispatchRequest["command"]["environment"];
  readonly span: SourceSpan;
  readonly inPipeline: boolean;
  readonly provenance: BashDispatchRequest["provenance"];
  readonly recordExecutionGap?: (
    reason: import("./walker.js").ExecutionUnknownReason,
    processEffect: import("./walker.js").ProcessEffect,
  ) => void;
  readonly continueWithSource: BashDispatchRequest["continueWithSource"];
  readonly continueWithInvocation: BashDispatchRequest["continueWithInvocation"];
  readonly continueWithOpaque: BashDispatchRequest["continueWithOpaque"];
}

export interface StructuralHandler {
  readonly name: string;
  preflight?(
    cursor: InvocationCursor,
    context: Omit<StructuralDispatchContext, "continueWithSource" | "continueWithInvocation" | "continueWithOpaque">,
  ): BashPreflightResult;
  handle(cursor: InvocationCursor, context: StructuralDispatchContext): BashDispatchResult;
}

export type CommandHandler = StructuralHandler;

const CONTINUE_PREFLIGHT: BashPreflightResult = Object.freeze({ kind: "continue" });
const structures = new Map(structuralHandlers.map((handler) => [handler.name, handler]));

export function continuePreflight(): BashPreflightResult {
  return CONTINUE_PREFLIGHT;
}

/** Structural deny-only pass over normalized words before substitution work is admitted. */
export function preflightCommand(request: BashPreflightRequest): BashPreflightResult {
  const executable = request.command.executable;
  if (!executable || executable.kind !== "known") {
    return CONTINUE_PREFLIGHT;
  }
  const structural = structures.get(handlerName(executable.value));
  if (!structural?.preflight) {
    return CONTINUE_PREFLIGHT;
  }
  return structural.preflight(
    freeze({ invocation: request.command }),
    freeze({
      environment: request.command.environment,
      span: request.span,
      inPipeline: request.inPipeline,
      provenance: request.provenance,
      recordExecutionGap: (reason, processEffect) =>
        request.recordPolicyEvent?.(
          projectExecutionGapEvent(reason, {
            environment: request.command.environment,
            span: request.span,
            provenance: request.provenance,
            inPipeline: request.inPipeline,
            processEffect,
          }),
        ),
    }),
  );
}

/** Dispatches only the structural shell handlers; permission decisions belong to loaded policies. */
export function dispatchCommand(request: BashDispatchRequest): BashDispatchResult {
  const event = projectInvocationEvent(request.command, {
    environment: request.command.environment,
    span: request.span,
    provenance: request.provenance,
    inPipeline: request.inPipeline,
    processEffect: request.processEffect,
    ...(request.assignmentContext !== undefined ? { assignments: request.assignmentContext } : {}),
    ...(request.prefixAssignmentContext !== undefined ? { prefixAssignments: request.prefixAssignmentContext } : {}),
    ...(request.cwd !== undefined ? { cwd: request.cwd } : {}),
    ...(request.executableFilesystem !== undefined ? { executableFilesystem: request.executableFilesystem } : {}),
    executionTarget: request.executionTarget,
  });
  request.recordPolicyEvent?.(event);
  const redirect = analyzeSecretRedirectInvocation(request.command);
  if (redirect.kind === "deny") {
    return policyDeny(request.span, redirect.evidence);
  }
  const executable = request.command.executable;
  if (!executable) {
    return safe();
  }
  if (executable.kind !== "known") {
    return indeterminate(request.span);
  }

  const cursor = freeze({ invocation: request.command });
  const context: StructuralDispatchContext = freeze({
    environment: request.command.environment,
    span: request.span,
    inPipeline: request.inPipeline,
    provenance: request.provenance,
    continueWithSource: request.continueWithSource,
    continueWithInvocation: request.continueWithInvocation,
    continueWithOpaque: request.continueWithOpaque,
  });
  const structural =
    request.executionTarget === "external-path" && isBashBuiltin(handlerName(executable.value))
      ? undefined
      : structures.get(handlerName(executable.value));
  if (!structural) {
    return unknownStructuralHandler.handle(cursor, context);
  }

  const result = structural.handle(cursor, context);
  if ("kind" in result) {
    if (result.kind !== "indeterminate" && result.kind !== "failure") {
      return result;
    }
    const opaque = request.continueWithOpaque("structural-parse-failure");
    if ("kind" in opaque) {
      return strongestOutcome([result, opaque]);
    }
    recordExecutionGaps(request, opaque.children ?? []);
    return dispatchResult(strongestOutcome([result, opaque.outcome]), opaque.children);
  }
  recordExecutionGaps(request, result.children ?? []);
  return result;
}

/** Match only an exact final executable component, preserving path-qualified command behavior. */
function handlerName(executable: string): string {
  return executable.includes("/") ? basename(executable) : executable;
}

function recordExecutionGaps(
  request: BashDispatchRequest,
  children: readonly {
    readonly target: { readonly kind: string; readonly reason?: string };
    readonly environment: BashDispatchRequest["command"]["environment"];
    readonly provenance: BashDispatchRequest["provenance"];
    readonly inPipeline: boolean;
    readonly processEffect: BashDispatchRequest["processEffect"];
  }[],
): void {
  for (const child of children) {
    if (child.target.kind !== "opaque" || !child.target.reason) {
      continue;
    }
    request.recordPolicyEvent?.(
      projectExecutionGapEvent(child.target.reason, {
        environment: child.environment,
        span: request.span,
        provenance: child.provenance,
        inPipeline: child.inPipeline,
        processEffect: child.processEffect,
      }),
    );
  }
}

function dispatchResult(outcome: Outcome, children: readonly BashChildExecution[] | undefined): BashDispatchResult {
  return children ? freeze({ outcome, children }) : freeze(outcome);
}

function freeze<T extends object>(value: T): T {
  return Object.freeze(value);
}
