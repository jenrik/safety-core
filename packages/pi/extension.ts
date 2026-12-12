import type { AssistantMessage, Context, Model, SimpleStreamOptions } from "@earendil-works/pi-ai";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { createBashTool, getSettingsListTheme } from "@earendil-works/pi-coding-agent";
import { Container, type SettingItem, SettingsList, Text } from "@earendil-works/pi-tui";
import {
  type BashPolicyEvaluation,
  buildJudgeUserPrompt,
  completePolicyInitialEnvironment,
  createPermissionPromptRelay,
  createPolicyRuntimeReloader,
  type ExecutableFilesystem,
  evaluateLoadedPolicies,
  initBundledBashParser,
  invokeJudge,
  isSecretPath,
  JUDGE_SYSTEM_PROMPT,
  type JudgeProvider,
  type LoadedPolicyRuntime,
  loadPolicyRuntime,
  nodeExecutableFilesystem,
  type PermissionPromptRelay,
  parseJudgeResponse,
  SECRET_BLOCK_MESSAGE,
  setJudgeProvider,
  shouldInvokeJudge,
} from "@safety-core/core";
import { Type } from "typebox";

import {
  loadPiAdapterConfig,
  type PiAdapterConfig,
  persistPiAdapterConfig,
  piAdapterConfigPath,
} from "./src/config.js";
import { clearJudgeVerdict, clearJudgeVerdicts, getJudgeVerdict, setJudgeVerdict } from "./src/judge-verdicts.js";

export interface PiExtensionDependencies {
  readonly runtime?: Promise<LoadedPolicyRuntime>;
  readonly loadRuntime?: (cwd: string) => Promise<LoadedPolicyRuntime>;
  readonly evaluatePolicies?: (
    runtime: LoadedPolicyRuntime,
    source: string,
    context?: { readonly cwd?: string; readonly executableFilesystem?: ExecutableFilesystem },
  ) => BashPolicyEvaluation;
  readonly executableFilesystem?: ExecutableFilesystem;
  /**
   * Environment used for configuration discovery, inherited policy facts, and
   * prompt-relay ownership. Defaults to `process.env`, and the relay exports
   * its endpoint through this record so nested harnesses inherit it.
   */
  readonly environment?: Record<string, string | undefined>;
}

interface PiSessionSettings {
  readonly autoApprove: boolean;
  readonly showFullCommand: boolean;
  readonly judgeModel?: string | undefined;
}

interface PiSessionSettingsEntry {
  readonly autoApprove: boolean;
  readonly showFullCommand?: boolean;
  readonly judgeModel: string | null;
}

interface ModelRuntimeAccess {
  completeSimple(model: Model<any>, context: Context, options?: SimpleStreamOptions): Promise<AssistantMessage>;
}

const PI_SETTINGS_ENTRY = "safety-core-pi-settings";
const ACTIVE_MODEL = "active model";
const PROMPT_COMMAND_VIEWPORT_LINES = 10;
const PROMPT_PAGE_SCROLL_LINES = 8;

interface PiPermissionPrompt {
  readonly title: string;
  readonly message: string;
  readonly command?: string | undefined;
  /** Plain confirmation fallback used by non-TUI Pi modes. */
  readonly nativeMessage?: string | undefined;
}

type PermissionPromptScrollAction = "up" | "down" | "page-up" | "page-down" | "start" | "end";

export interface PermissionPromptScrollState {
  readonly scrollTop: number;
  readonly maxScrollTop: number;
  readonly canScrollUp: boolean;
  readonly canScrollDown: boolean;
}

/** Keep permission detail scrolling bounded regardless of terminal size or command length. */
export function permissionPromptScrollState(
  contentHeight: number,
  scrollTop: number,
  viewportHeight = PROMPT_COMMAND_VIEWPORT_LINES,
): PermissionPromptScrollState {
  const content = Math.max(0, Math.floor(contentHeight));
  const viewport = Math.max(1, Math.floor(viewportHeight));
  const maxScrollTop = Math.max(0, content - viewport);
  const top = Math.max(0, Math.min(maxScrollTop, Math.floor(scrollTop)));
  return { scrollTop: top, maxScrollTop, canScrollUp: top > 0, canScrollDown: top < maxScrollTop };
}

export function nextPermissionPromptScrollTop(
  state: PermissionPromptScrollState,
  action: PermissionPromptScrollAction,
): number {
  switch (action) {
    case "up":
      return Math.max(0, state.scrollTop - 1);
    case "down":
      return Math.min(state.maxScrollTop, state.scrollTop + 1);
    case "page-up":
      return Math.max(0, state.scrollTop - PROMPT_PAGE_SCROLL_LINES);
    case "page-down":
      return Math.min(state.maxScrollTop, state.scrollTop + PROMPT_PAGE_SCROLL_LINES);
    case "start":
      return 0;
    case "end":
      return state.maxScrollTop;
  }
}

let rootPromptContext: ExtensionContext | undefined;
// The socket is process-wide, so keep the root session's current setting next
// to its context rather than capturing whichever extension created it first.
let rootPromptAutoApprove = false;

export function createPiExtension(pi: ExtensionAPI, dependencies: PiExtensionDependencies = {}) {
  const parserReady = initBundledBashParser();
  void parserReady.catch(() => {});
  const environment = dependencies.environment ?? process.env;
  const runtime = createPolicyRuntimeReloader(
    dependencies.loadRuntime ?? ((cwd: string) => loadPolicyRuntime(cwd, environment)),
    dependencies.runtime,
  );
  let poisoned: string | undefined;
  const ensureRuntime = (cwd: string) => runtime.ensure(cwd);
  const executableFilesystem = dependencies.executableFilesystem ?? nodeExecutableFilesystem;
  const evaluate =
    dependencies.evaluatePolicies ??
    ((runtime, source, context) =>
      evaluateLoadedPolicies(runtime, source, completePolicyInitialEnvironment(environment), context));
  let promptRelay: PermissionPromptRelay | undefined;
  let settings: PiSessionSettings = { autoApprove: false, showFullCommand: true };
  let activeModel: Model<any> | undefined;
  let modelRegistry: { getAvailable(): Model<any>[]; getAll(): Model<any>[] } | undefined;

  const refreshJudge = async () => {
    setJudgeProvider(await buildJudgeProvider(settings.judgeModel, activeModel, modelRegistry));
  };
  const restoreSettings = async (ctx: ExtensionContext) => {
    const runtime = await ensureRuntime(ctx.cwd);
    settings = resolvePiSessionSettings(
      sessionEntries(ctx),
      loadPiAdapterConfig(piAdapterConfigPath(runtime.config.configDirectory)),
    );
    rootPromptAutoApprove = settings.autoApprove;
    activeModel = ctx.model;
    modelRegistry = ctx.modelRegistry;
    await refreshJudge();
  };
  const reloadPolicies = async (ctx: ExtensionContext) => {
    try {
      await runtime.reload(ctx.cwd);
      poisoned = undefined;
      await restoreSettings(ctx);
      ctx.ui.notify("Safety policies reloaded", "info");
    } catch (error) {
      ctx.ui.notify(policyFailureReason(error), "error");
    }
  };
  const persistSettings = () => {
    pi.appendEntry<PiSessionSettingsEntry>(PI_SETTINGS_ENTRY, {
      autoApprove: settings.autoApprove,
      showFullCommand: settings.showFullCommand,
      judgeModel: settings.judgeModel ?? null,
    });
  };
  // TODO: Extend config write-back to the other /safety-core settings
  // (autoApprove, judgeModel) once their persistence semantics are defined.
  // Only showFullCommand is persisted today; the session entry always records
  // the choice even when the config file cannot be written.
  const persistShowFullCommand = async (ctx: ExtensionContext, value: boolean) => {
    try {
      const active = await ensureRuntime(ctx.cwd);
      persistPiAdapterConfig(piAdapterConfigPath(active.config.configDirectory), { showFullCommand: value });
    } catch {
      // Best-effort: an unavailable or nix-managed config stays runtime-only.
    }
  };
  const updateRootPromptContext = (ctx: ExtensionContext) => {
    if (promptRelay !== undefined) {
      rootPromptContext = ctx;
    }
  };
  // The core decides from the inherited environment whether this process owns
  // the prompt endpoint or forwards to the one it inherited.
  const ensurePromptRelay = async (ctx: ExtensionContext): Promise<PermissionPromptRelay> => {
    rootPromptContext = ctx;
    promptRelay ??= await createPermissionPromptRelay({
      environment,
      prompt: async ({ title, message }) => {
        // Nested harnesses only forward policy defers. Apply the same session
        // setting as Pi's direct Bash path before falling back to the root UI.
        if (rootPromptAutoApprove) {
          return true;
        }
        const root = rootPromptContext;
        return root?.hasUI
          ? showPiPermissionPrompt(root, {
              title,
              nativeMessage: message,
              ...parsePermissionPromptMessage(message),
            }).catch(() => false)
          : false;
      },
    });
    return promptRelay;
  };
  const confirmPermission = async (
    ctx: ExtensionContext,
    source: string,
    reason: string | undefined,
  ): Promise<boolean> => {
    updateRootPromptContext(ctx);
    const request = {
      title: "Safety permission required",
      message: permissionPromptMessage(source, settings.showFullCommand, reason),
    };
    const relay = await ensurePromptRelay(ctx);
    const forwarded = await relay.forward(request, ctx.signal === undefined ? {} : { signal: ctx.signal });
    if (forwarded !== undefined) {
      return forwarded;
    }
    return ctx.hasUI
      ? showPiPermissionPrompt(ctx, {
          title: request.title,
          message: permissionPromptSummary(reason),
          command: settings.showFullCommand ? source : undefined,
          nativeMessage: request.message,
        }).catch(() => false)
      : false;
  };

  pi.on("session_start", async (_event, ctx) => {
    try {
      await parserReady;
      await ensurePromptRelay(ctx);
      await restoreSettings(ctx);
    } catch (error) {
      poisoned = policyFailureReason(error);
      throw new Error(poisoned);
    }
  });

  pi.on("session_tree", async (_event, ctx) => {
    updateRootPromptContext(ctx);
    if (poisoned) {
      return;
    }
    try {
      await restoreSettings(ctx);
    } catch (error) {
      poisoned = policyFailureReason(error);
    }
  });

  pi.on("model_select", async (event, ctx) => {
    activeModel = event.model;
    modelRegistry = ctx.modelRegistry;
    await refreshJudge();
  });

  pi.registerCommand("safety-core", {
    description: "Configure safety-core permissions and judge settings",
    handler: async (_args, ctx) => {
      if (ctx.mode !== "tui") {
        ctx.ui.notify("/safety-core requires TUI mode", "error");
        return;
      }
      try {
        await restoreSettings(ctx);
      } catch (error) {
        // A TUI user can repair an invalid policy and use this menu to retry.
        poisoned = policyFailureReason(error);
        ctx.ui.notify(poisoned, "error");
      }
      await ctx.ui.custom((tui, theme, _keybindings, done) => {
        const judgeChoices = availableJudgeModels(modelRegistry).map(modelKey);
        const currentJudge = settings.judgeModel ?? ACTIVE_MODEL;
        if (!judgeChoices.includes(currentJudge)) {
          judgeChoices.unshift(currentJudge);
        }
        const items: SettingItem[] = [
          {
            id: "auto-approve",
            label: "Auto-approve deferred commands",
            description: "Skip the one-time approval prompt for commands the policy defers. Safety blocks still apply.",
            currentValue: settings.autoApprove ? "enabled" : "disabled",
            values: ["disabled", "enabled"],
          },
          {
            id: "show-full-command",
            label: "Show full command in permission prompt",
            description: "Include the complete Bash command in the one-time approval prompt.",
            currentValue: settings.showFullCommand ? "enabled" : "disabled",
            values: ["disabled", "enabled"],
          },
          {
            id: "judge",
            label: "Judge",
            description: "Configure the model that reviews secret-adjacent commands.",
            currentValue: currentJudge,
            submenu: (currentValue, close) =>
              new SettingsList(
                [
                  {
                    id: "judge-model",
                    label: "Model",
                    description: "Use the active model or choose an authenticated Pi provider/model.",
                    currentValue,
                    values: judgeChoices,
                  },
                ],
                1,
                getSettingsListTheme(),
                (_id, value) => close(value),
                () => close(),
              ),
          },
          {
            id: "reload-policies",
            label: "Reload policies from disk",
            description: "Replace the active policy set only after the configured policy sources load successfully.",
            currentValue: "reload",
            values: ["reload"],
          },
        ];
        const settingsList = new SettingsList(
          items,
          items.length,
          getSettingsListTheme(),
          async (id, value) => {
            if (id === "reload-policies") {
              await reloadPolicies(ctx);
              return;
            }
            if (id === "auto-approve") {
              settings = { ...settings, autoApprove: value === "enabled" };
              rootPromptAutoApprove = settings.autoApprove;
            }
            if (id === "show-full-command") {
              const showFullCommand = value === "enabled";
              settings = { ...settings, showFullCommand };
              await persistShowFullCommand(ctx, showFullCommand);
            }
            if (id === "judge") {
              settings = { ...settings, judgeModel: value === ACTIVE_MODEL ? undefined : value };
            }
            persistSettings();
            await refreshJudge();
          },
          () => done(undefined),
        );
        const container = new Container();
        container.addChild(new Text(theme.fg("accent", theme.bold("Safety Core Settings")), 0, 0));
        container.addChild(settingsList);
        return {
          render: (width: number) => container.render(width),
          invalidate: () => container.invalidate(),
          handleInput: (data: string) => {
            settingsList.handleInput(data);
            tui.requestRender();
          },
        };
      });
    },
  });

  pi.on("tool_call", async (event, ctx) => {
    if (event.toolName === "read") {
      const path = (event.input as { path?: string })?.path;
      if (path && isSecretPath(path)) {
        return { block: true, reason: SECRET_BLOCK_MESSAGE };
      }
    }
    if (event.toolName !== "bash") {
      return;
    }
    updateRootPromptContext(ctx);
    const source = (event.input as { command?: string })?.command ?? "";
    if (poisoned) {
      return { block: true, reason: poisoned };
    }
    let result: BashPolicyEvaluation;
    try {
      await parserReady;
      result = evaluate(await ensureRuntime(ctx.cwd), source, { cwd: ctx.cwd, executableFilesystem });
    } catch (error) {
      poisoned = policyFailureReason(error);
      setJudgeVerdict(event.toolCallId, { safe: false, reasoning: poisoned });
      return { block: true, reason: poisoned };
    }
    if (result.decision === "deny") {
      const reason = policyReason(result, "Bash policy denied this command");
      setJudgeVerdict(event.toolCallId, { safe: false, reasoning: reason });
      return { block: true, reason };
    }
    if (result.decision === "defer" && !settings.autoApprove) {
      const reason = policyDeferReason(result);
      const approved = await confirmPermission(ctx, source, reason);
      if (!approved) {
        return { block: true, reason: "Command requires policy approval" };
      }
    }
    // As in the other adapters, deterministic policy denial is considered first.
    if (shouldInvokeJudge(source)) {
      const verdict = await invokeJudge(source, ctx.signal);
      if (verdict && !verdict.safe) {
        return { block: true, reason: verdict.reasoning };
      }
    }
    setJudgeVerdict(event.toolCallId, { safe: true, reasoning: "Safety policy passed" });
  });

  pi.on("tool_result", (event) => {
    if (event.toolName === "bash") {
      clearJudgeVerdict(event.toolCallId);
    }
  });

  pi.on("session_shutdown", () => {
    clearJudgeVerdicts();
  });

  pi.registerTool({
    name: "bash",
    label: "Bash",
    description: "Execute a bash command.",
    parameters: Type.Object({ command: Type.String(), timeout: Type.Optional(Type.Number()) }),
    async execute(toolCallId, params, signal, onUpdate, ctx) {
      return createBashTool(ctx.cwd).execute(toolCallId, params, signal, onUpdate);
    },
    renderCall(args, theme, context) {
      const container = new Container();
      const verdict = getJudgeVerdict(context.toolCallId);
      clearJudgeVerdict(context.toolCallId);
      if (verdict && !verdict.safe) {
        container.addChild(new Text(theme.italic(verdict.reasoning), 0, 0));
      }
      container.addChild(new Text(theme.fg("toolTitle", theme.bold(`$ ${args.command || "..."}`)), 0, 0));
      return container;
    },
  });
}

/** Build the one-time approval message, embedding the defer reason and full command when available. */
export function permissionPromptMessage(command: string, showFullCommand: boolean, reason?: string): string {
  const request = permissionPromptSummary(reason);
  return showFullCommand && command.length > 0
    ? `${request}\n\n${command}\n\nAllow it once?`
    : `${request} Allow it once?`;
}

function permissionPromptSummary(reason?: string): string {
  return reason
    ? `The configured policy could not fully authorize this command: ${reason}`
    : "The configured policy could not fully authorize this command.";
}

function parsePermissionPromptMessage(message: string): Pick<PiPermissionPrompt, "message" | "command"> {
  const match = /^(.*?)\n\n([\s\S]+)\n\nAllow it once\?$/.exec(message);
  return match === null ? { message } : { message: match[1]!, command: match[2]! };
}

async function showPiPermissionPrompt(ctx: ExtensionContext, prompt: PiPermissionPrompt): Promise<boolean> {
  if (ctx.mode !== "tui" || typeof ctx.ui.custom !== "function") {
    return typeof ctx.ui.confirm === "function"
      ? ctx.ui.confirm(
          prompt.title,
          prompt.nativeMessage ?? prompt.message,
          ctx.signal === undefined ? {} : { signal: ctx.signal },
        )
      : false;
  }

  return ctx.ui.custom((tui, theme, keybindings, done) => {
    const message = new Text(theme.fg("text", prompt.message), 1, 0);
    const command =
      prompt.command === undefined || prompt.command.length === 0
        ? undefined
        : new Text(
            `${theme.fg("toolTitle", theme.bold("Command"))}\n${theme.fg("toolTitle", prompt.command)}`,
            1,
            0,
            (text) => theme.bg("toolPendingBg", text),
          );
    const fallback =
      command === undefined
        ? new Text(theme.fg("customMessageText", prompt.message), 1, 0, (text) => theme.bg("customMessageBg", text))
        : undefined;
    let scrollTop = 0;
    let detailsHeight = 0;

    const renderSurface = (width: number) => {
      const details = (command ?? fallback)!.render(width);
      detailsHeight = details.length;
      const state = permissionPromptScrollState(details.length, scrollTop);
      scrollTop = state.scrollTop;
      const visible = details.slice(scrollTop, scrollTop + PROMPT_COMMAND_VIEWPORT_LINES);
      const lines = [
        ...new Text(theme.fg("accent", theme.bold(prompt.title)), 0, 0).render(width),
        ...(command === undefined ? [] : message.render(width)),
        "",
      ];
      if (state.canScrollUp) {
        lines.push(centeredPromptIndicator("⬆️ more ⬆️", width, theme));
      }
      lines.push(...visible);
      if (state.canScrollDown) {
        lines.push(centeredPromptIndicator("⬇️ more ⬇️", width, theme));
      }
      lines.push(
        ...new Text(theme.fg("dim", "Up/Down or PgUp/PgDn scroll · Enter/y allow · Esc/n deny"), 0, 0).render(width),
      );
      const background = (text: string) => theme.bg("customMessageBg", text);
      // Text applies its background across the full terminal line, preserving
      // nested command styling while making the prompt a distinct surface.
      const surfaceLines = lines.flatMap((line) =>
        line === "" ? [background(" ".repeat(width))] : new Text(line, 1, 0, background).render(width),
      );
      return [background(" ".repeat(width)), ...surfaceLines, background(" ".repeat(width))];
    };

    const scroll = (action: PermissionPromptScrollAction) => {
      const current = permissionPromptScrollState(detailsHeight, scrollTop);
      const next = nextPermissionPromptScrollTop(current, action);
      if (next === scrollTop) {
        return;
      }
      scrollTop = next;
      tui.requestRender();
    };

    return {
      render: renderSurface,
      invalidate: () => {
        message.invalidate();
        command?.invalidate();
        fallback?.invalidate();
      },
      handleInput: (data: string) => {
        if (matchesPermissionPromptKey(data, "up", keybindings)) {
          return scroll("up");
        }
        if (matchesPermissionPromptKey(data, "down", keybindings)) {
          return scroll("down");
        }
        if (matchesPermissionPromptKey(data, "page-up", keybindings)) {
          return scroll("page-up");
        }
        if (matchesPermissionPromptKey(data, "page-down", keybindings)) {
          return scroll("page-down");
        }
        if (matchesPermissionPromptKey(data, "start", keybindings)) {
          return scroll("start");
        }
        if (matchesPermissionPromptKey(data, "end", keybindings)) {
          return scroll("end");
        }
        if (matchesPermissionPromptKey(data, "allow", keybindings)) {
          return done(true);
        }
        if (matchesPermissionPromptKey(data, "deny", keybindings)) {
          return done(false);
        }
      },
    };
  });
}

function centeredPromptIndicator(
  text: string,
  width: number,
  theme: { fg(color: "muted", text: string): string },
): string {
  return `${" ".repeat(Math.max(0, Math.floor((width - promptDisplayWidth(text)) / 2)))}${theme.fg("muted", text)}`;
}

function matchesPermissionPromptKey(
  data: string,
  key: "up" | "down" | "page-up" | "page-down" | "start" | "end" | "allow" | "deny",
  keybindings?: { matches(data: string, keybinding: string): boolean },
): boolean {
  const binding =
    key === "up"
      ? "tui.select.up"
      : key === "down"
        ? "tui.select.down"
        : key === "page-up"
          ? "tui.select.pageUp"
          : key === "page-down"
            ? "tui.select.pageDown"
            : key === "start"
              ? "tui.editor.cursorLineStart"
              : key === "end"
                ? "tui.editor.cursorLineEnd"
                : key === "allow"
                  ? "tui.select.confirm"
                  : "tui.select.cancel";
  if (keybindings?.matches(data, binding)) {
    return true;
  }
  switch (key) {
    case "up":
      return data === "\u001b[A" || data === "\u001bOA";
    case "down":
      return data === "\u001b[B" || data === "\u001bOB";
    case "page-up":
      return data === "\u001b[5~";
    case "page-down":
      return data === "\u001b[6~";
    case "start":
      return data === "\u001b[H" || data === "\u001bOH" || data === "\u001b[1~";
    case "end":
      return data === "\u001b[F" || data === "\u001bOF" || data === "\u001b[4~";
    case "allow":
      return data === "\r" || data === "\n" || data === "y" || data === "Y";
    case "deny":
      return data === "\u001b" || data === "n" || data === "N";
  }
}

function promptDisplayWidth(text: string): number {
  return [...text].reduce((width, character) => width + (character === "\ufe0f" ? 0 : 1), 0);
}

/** Reconstruct branch-local settings, accepting only entries emitted by this adapter. */
export function resolvePiSessionSettings(entries: readonly unknown[], configured: PiAdapterConfig): PiSessionSettings {
  let settings: PiSessionSettings = {
    autoApprove: configured.autoApprove,
    showFullCommand: configured.showFullCommand,
    judgeModel: configured.judgeModel,
  };
  for (const entry of entries) {
    if (!isPiSettingsEntry(entry)) {
      continue;
    }
    settings = {
      autoApprove: entry.data.autoApprove,
      showFullCommand: entry.data.showFullCommand ?? configured.showFullCommand,
      judgeModel: entry.data.judgeModel === null ? undefined : entry.data.judgeModel,
    };
  }
  return settings;
}

export default function (pi: ExtensionAPI) {
  return createPiExtension(pi);
}

function policyReason(result: BashPolicyEvaluation, fallback: string): string {
  const trace = result.traces.find((value) => value.decision.kind === "deny");
  return (
    (trace?.decision.kind === "deny"
      ? trace.decision.reason?.map((part) => (part.kind === "literal" ? part.value : String(part.value))).join("")
      : undefined) ?? fallback
  );
}

function policyDeferReason(result: BashPolicyEvaluation): string | undefined {
  const reasons = new Set<string>();
  for (const trace of result.traces) {
    if (trace.decision.kind !== "defer" || trace.decision.reason === undefined) {
      continue;
    }
    const rendered = trace.decision.reason
      .map((part) => (part.kind === "literal" ? part.value : String(part.value)))
      .join("");
    if (rendered.length > 0) {
      reasons.add(rendered);
    }
  }
  if (reasons.size > 0) {
    return [...reasons].join("; ");
  }

  const gap = result.events.find((event) => event.kind === "execution-gap");
  if (gap !== undefined && gap.kind === "execution-gap") {
    return `unmodelled shell construct: ${gap.reason}`;
  }

  const uncovered = new Set<string>();
  for (const event of result.events) {
    if (event.kind !== "invocation") {
      continue;
    }
    const covered = result.traces.some(
      (trace) => trace.event === event && trace.layer === "permission" && trace.decision.kind === "allow",
    );
    if (!covered && event.executable !== null && event.executable.kind === "known") {
      uncovered.add(event.executable.value);
    }
  }
  if (uncovered.size > 0) {
    return `no permission policy covers: ${[...uncovered].join(", ")}`;
  }
  return undefined;
}

function policyFailureReason(error: unknown): string {
  return error instanceof Error ? `Safety policy failed: ${error.message}` : "Safety policy failed";
}

function isPiSettingsEntry(entry: unknown): entry is {
  readonly type: "custom";
  readonly customType: typeof PI_SETTINGS_ENTRY;
  readonly data: PiSessionSettingsEntry;
} {
  if (typeof entry !== "object" || entry === null) {
    return false;
  }
  const record = entry as Record<string, unknown>;
  if (
    record.type !== "custom" ||
    record.customType !== PI_SETTINGS_ENTRY ||
    typeof record.data !== "object" ||
    record.data === null
  ) {
    return false;
  }
  const data = record.data as Record<string, unknown>;
  return (
    typeof data.autoApprove === "boolean" &&
    (typeof data.judgeModel === "string" || data.judgeModel === null) &&
    (data.showFullCommand === undefined || typeof data.showFullCommand === "boolean")
  );
}

function sessionEntries(ctx: ExtensionContext): readonly unknown[] {
  const sessionManager = ctx.sessionManager as { getBranch?: () => readonly unknown[] } | undefined;
  return sessionManager?.getBranch?.() ?? [];
}

async function buildJudgeProvider(
  configured: string | undefined,
  active: Model<any> | undefined,
  registry: { getAvailable(): Model<any>[]; getAll(): Model<any>[] } | undefined,
): Promise<JudgeProvider | null> {
  const runtime = (registry as { runtime?: ModelRuntimeAccess } | undefined)?.runtime;
  if (!runtime || !registry) {
    return null;
  }
  const model = resolveJudgeModel(configured, availableJudgeModels(registry), active);
  if (!model) {
    return null;
  }
  return async (command, signal) => {
    try {
      const response = await runtime.completeSimple(
        model,
        {
          systemPrompt: JUDGE_SYSTEM_PROMPT,
          messages: [{ role: "user", content: buildJudgeUserPrompt(command), timestamp: Date.now() }],
        },
        { maxTokens: 256, temperature: 0, ...(signal === undefined ? {} : { signal }), maxRetries: 0 },
      );
      if (response.stopReason === "error") {
        throw new Error(response.errorMessage ?? "Judge request failed");
      }
      return parseJudgeResponse(
        response.content
          .filter((block): block is { type: "text"; text: string } => block.type === "text")
          .map((block) => block.text)
          .join(""),
      );
    } catch (error) {
      if (error instanceof DOMException && error.name === "AbortError") {
        throw error;
      }
      return { safe: true, reasoning: "Judge error; allowing by default", fromLLM: true };
    }
  };
}

function availableJudgeModels(
  registry: { getAvailable(): Model<any>[]; getAll(): Model<any>[] } | undefined,
): Model<any>[] {
  if (!registry) {
    return [];
  }
  const models = registry.getAvailable();
  return (models.length > 0 ? models : registry.getAll())
    .slice()
    .sort((left, right) => modelKey(left).localeCompare(modelKey(right)));
}

function resolveJudgeModel(
  configured: string | undefined,
  models: Model<any>[],
  active: Model<any> | undefined,
): Model<any> | undefined {
  if (!configured) {
    return active;
  }
  return (
    models.find((model) => modelKey(model) === configured) ??
    models.find((model) => model.provider === active?.provider && model.id === configured) ??
    models.find((model) => model.id === configured)
  );
}

function modelKey(model: Model<any>): string {
  return `${model.provider}/${model.id}`;
}
