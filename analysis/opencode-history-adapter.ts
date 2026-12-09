import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { initBashParser, setJudgeProvider, unavailableExecutableFilesystem } from "../src/index.ts";
import {
  createOpenCodeV2PolicyRuntime,
  type OpenCodeV2PermissionEvent,
  type OpenCodeV2PolicyRuntime,
  type OpenCodeV2ToolEvent,
} from "../adapters/opencode-v2.ts";

/**
 * Replay recorded OpenCode Bash calls through the production V2 policy runtime.
 *
 * The adapter deliberately never executes a command. It supplies the same
 * V2 tool and permission events without executing commands.
 */
export interface HistoricalBashEvent {
  readonly command: string;
  readonly nativePermission?: "allow" | "ask" | "deny";
}

export interface HistoricalBashPolicyResult {
  readonly command: string;
  readonly policyDecision: "allow" | "ask" | "deny";
  readonly policyAllowed: boolean;
  readonly policyDenied: boolean;
  readonly reason: string | null;
}

export async function replayHistoricalBashEvent(event: HistoricalBashEvent): Promise<HistoricalBashPolicyResult> {
  const [result] = await replayHistoricalBashEvents([event]);
  return result!;
}

/** Replay an offline event batch using one initialized production plugin. */
export async function replayHistoricalBashEvents(
  events: readonly HistoricalBashEvent[],
): Promise<readonly HistoricalBashPolicyResult[]> {
  if (events.length === 0) {
    return Object.freeze([]);
  }
  for (const event of events) {
    validateEvent(event);
  }

  // Source checkouts keep the grammar under node_modules; packaged adapters
  // keep it at their root. Initialize before importing the production plugin.
  const root = fileURLToPath(new URL("..", import.meta.url));
  const packagedGrammar = `${root}/packages/core/tree-sitter-bash.wasm`;
  await initBashParser(
    root,
    existsSync(packagedGrammar) ? packagedGrammar : `${root}/node_modules/tree-sitter-bash/tree-sitter-bash.wasm`,
  );
  const policy = await loadPolicyRuntime();

  const results: HistoricalBashPolicyResult[] = [];
  for (const [index, event] of events.entries()) {
    results.push(await replayWithPolicy(event, policy, String(index)));
  }
  return Object.freeze(results);
}

async function replayWithPolicy(
  event: HistoricalBashEvent,
  policy: OpenCodeV2PolicyRuntime,
  callID: string,
): Promise<HistoricalBashPolicyResult> {
  // The production plugin shares this provider at module scope. Clear it for
  // every event so a concurrently loaded plugin cannot enable live judging.
  setJudgeProvider(null);
  const identity = { sessionID: "safety-core-offline-replay", id: callID };
  const toolEvent: OpenCodeV2ToolEvent = { tool: "shell", ...identity, input: { command: event.command } };
  try {
    await policy.before(toolEvent);
  } catch (error) {
    return result(event.command, "deny", errorMessage(error));
  }

  const permissionEvent: OpenCodeV2PermissionEvent = {
    action: "shell",
    sessionID: identity.sessionID,
    source: { type: "tool", id: callID },
    effect: event.nativePermission ?? "ask",
  };
  try {
    await policy.evaluatePermission(permissionEvent);
  } finally {
    policy.after(toolEvent);
  }
  const policyDecision = permissionEvent.effect;
  if (policyDecision !== "allow" && policyDecision !== "ask" && policyDecision !== "deny") {
    throw new Error(`OpenCode V2 runtime returned an invalid Bash permission status: ${String(policyDecision)}`);
  }
  return result(event.command, policyDecision, null);
}

function validateEvent(event: HistoricalBashEvent): void {
  if (!event || typeof event.command !== "string") {
    throw new Error("Historical Bash event command must be a string");
  }
  if (event.nativePermission && !["allow", "ask", "deny"].includes(event.nativePermission)) {
    throw new Error(`Invalid native Bash permission status: ${event.nativePermission}`);
  }
}

async function loadPolicyRuntime(): Promise<OpenCodeV2PolicyRuntime> {
  const keys = ["ANTHROPIC_API_KEY", "OPENAI_API_KEY"] as const;
  const original = new Map(keys.map((key) => [key, process.env[key]]));
  try {
    for (const key of keys) {
      delete process.env[key];
    }
    const policy = await createOpenCodeV2PolicyRuntime(
      { executableFilesystem: unavailableExecutableFilesystem },
      {
        location: { directory: process.cwd() },
        agent: { list: async () => [] },
        session: { get: async () => ({}), context: async () => [] },
      },
    );
    setJudgeProvider(null);
    return policy;
  } finally {
    for (const key of keys) {
      const value = original.get(key);
      if (value === undefined) {
        delete process.env[key];
      } else {
        process.env[key] = value;
      }
    }
  }
}

function result(
  command: string,
  policyDecision: HistoricalBashPolicyResult["policyDecision"],
  reason: string | null,
): HistoricalBashPolicyResult {
  return Object.freeze({
    command,
    policyDecision,
    policyAllowed: policyDecision === "allow",
    policyDenied: policyDecision === "deny",
    reason,
  });
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
