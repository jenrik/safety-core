import {
  createOpenCodeV2PolicyRuntime,
  type OpenCodeV2Context,
  type OpenCodeV2PermissionEvent,
  type OpenCodeV2PluginDependencies,
  type OpenCodeV2ToolEvent,
} from "../extension.ts";

type RuntimeContext = Pick<OpenCodeV2Context, "location" | "agent" | "session">;

export function openCodeContext(directory = process.cwd()): RuntimeContext {
  return {
    location: { directory },
    agent: { list: async () => [] },
    session: { get: async () => ({}), context: async () => [] },
  };
}

export function toolEvent(tool: string, sessionID: string, id: string, input: unknown): OpenCodeV2ToolEvent {
  return { tool, sessionID, id, input };
}

export function permissionEvent(
  sessionID: string,
  id: string,
  effect: OpenCodeV2PermissionEvent["effect"] = "ask",
): OpenCodeV2PermissionEvent {
  return { action: "shell", sessionID, source: { type: "tool", id }, effect };
}

export function createOpenCodeTestRuntime(
  dependencies: OpenCodeV2PluginDependencies = {},
  context: RuntimeContext = openCodeContext(),
) {
  // Policy evaluation and prompt relaying read the injected environment, so a
  // test run never inherits the harness endpoint that started it.
  return createOpenCodeV2PolicyRuntime({ environment: {}, ...dependencies }, context);
}
