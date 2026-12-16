import {
  type Context,
  createPolicyRuntime,
  type PermissionEvent,
  type PluginDependencies,
  type ToolEvent,
} from "../index.ts";

type RuntimeContext = Pick<Context, "location" | "agent" | "session">;

export function openCodeContext(directory = process.cwd()): RuntimeContext {
  return {
    location: { directory },
    agent: { list: async () => [] },
    session: { get: async () => ({}), context: async () => [] },
  };
}

export function toolEvent(tool: string, sessionID: string, id: string, input: unknown): ToolEvent {
  return { tool, sessionID, id, input };
}

export function permissionEvent(
  sessionID: string,
  id: string,
  effect: PermissionEvent["effect"] = "ask",
): PermissionEvent {
  return { action: "shell", sessionID, source: { type: "tool", id }, effect };
}

export function createOpenCodeTestRuntime(
  dependencies: PluginDependencies = {},
  context: RuntimeContext = openCodeContext(),
) {
  // Policy evaluation and prompt relaying read the injected environment, so a
  // test run never inherits the harness endpoint that started it.
  return createPolicyRuntime({ environment: {}, ...dependencies }, context);
}
