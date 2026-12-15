import { randomUUID } from "node:crypto";
import {
  accessSync,
  chmodSync,
  constants,
  lstatSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, join } from "node:path";

import { createHarnessCore, type HarnessCore } from "@safety-core/core";

/**
 * Pi's own configuration file, next to the shared `config.json`. Pi owns this
 * schema end to end: the core never parses it, so adapter settings can change
 * without touching the shared configuration format.
 */
export const PI_ADAPTER_CONFIG_FILENAME = "pi.json";

export interface PiAdapterConfig {
  /** Automatically accept policy-deferred Bash calls. */
  readonly autoApprove: boolean;
  /** Show the full command in the one-time permission prompt. */
  readonly showFullCommand: boolean;
  /** Optional Pi provider/model key used for the secret-command judge. */
  readonly judgeModel?: string;
}

/**
 * Partial settings to persist. `judgeModel: undefined` clears the key, so the
 * patch type spells the optional property out instead of inheriting
 * `exactOptionalPropertyTypes` from `PiAdapterConfig`.
 */
export interface PiAdapterConfigPatch {
  readonly autoApprove?: boolean;
  readonly showFullCommand?: boolean;
  readonly judgeModel?: string | undefined;
}

const DEFAULTS: PiAdapterConfig = Object.freeze({ autoApprove: false, showFullCommand: true });

/** Location of the Pi settings file inside a safety-core configuration directory. */
export function piAdapterConfigPath(configDirectory: string): string {
  return join(configDirectory, PI_ADAPTER_CONFIG_FILENAME);
}

/**
 * Read Pi settings from `path`. A missing file selects the defaults, because an
 * adapter configuration is optional; anything present must be valid, so a
 * typo fails the session instead of silently changing safety behavior.
 */
export function loadPiAdapterConfig(
  path: string,
  core: Pick<HarnessCore, "createPolicyStartupError"> = createHarnessCore(),
): PiAdapterConfig {
  let bytes: Buffer;
  try {
    bytes = readFileSync(path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      return DEFAULTS;
    }
    throw core.createPolicyStartupError(path, "cannot read Pi adapter configuration", error);
  }
  let value: unknown;
  try {
    value = JSON.parse(bytes.toString("utf8"));
  } catch (error) {
    throw core.createPolicyStartupError(path, "malformed JSON configuration", error);
  }
  return parsePiAdapterConfig(value, path, core);
}

function parsePiAdapterConfig(
  value: unknown,
  path: string,
  core: Pick<HarnessCore, "createPolicyStartupError">,
): PiAdapterConfig {
  if (value === undefined) {
    return DEFAULTS;
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw core.createPolicyStartupError(path, "Pi adapter configuration must be an object");
  }
  const record = value as Record<string, unknown>;
  const unknownKey = Object.keys(record).find(
    (key) => key !== "autoApprove" && key !== "showFullCommand" && key !== "judgeModel",
  );
  if (unknownKey !== undefined) {
    throw core.createPolicyStartupError(path, `unknown configuration key: ${unknownKey}`);
  }
  const autoApprove = record.autoApprove ?? false;
  if (typeof autoApprove !== "boolean") {
    throw core.createPolicyStartupError(path, "autoApprove must be a boolean");
  }
  const judgeModel = record.judgeModel;
  if (judgeModel !== undefined && (typeof judgeModel !== "string" || judgeModel.length === 0)) {
    throw core.createPolicyStartupError(path, "judgeModel must be a non-empty string");
  }
  const showFullCommand = record.showFullCommand ?? true;
  if (typeof showFullCommand !== "boolean") {
    throw core.createPolicyStartupError(path, "showFullCommand must be a boolean");
  }
  return Object.freeze({ autoApprove, showFullCommand, ...(judgeModel === undefined ? {} : { judgeModel }) });
}

/**
 * Best-effort persistence of Pi adapter settings. Only a regular, writable file
 * is replaced: a nix-managed symlink or otherwise unwritable file is left
 * untouched and `false` is returned. All errors are swallowed so a caller can
 * keep the override runtime-only without telling the user which path was taken.
 */
export function persistPiAdapterConfig(path: string, patch: PiAdapterConfigPatch): boolean {
  try {
    if (!lstatSync(path).isFile()) {
      return false;
    }
    accessSync(path, constants.W_OK);
    const current = loadPiAdapterConfig(path);
    const temporaryPath = join(dirname(path), `.${basename(path)}-${randomUUID()}.tmp`);
    try {
      writeFileSync(temporaryPath, `${JSON.stringify(prune({ ...current, ...patch }), null, 2)}\n`, { flag: "wx" });
      chmodSync(temporaryPath, statSync(path).mode);
      renameSync(temporaryPath, path);
    } finally {
      try {
        unlinkSync(temporaryPath);
      } catch {
        // Temporary-file cleanup must not turn a completed replacement into a failure.
      }
    }
    return true;
  } catch {
    return false;
  }
}

/** Keep the file to the keys it declares, so clearing the judge drops the key. */
function prune(config: PiAdapterConfigPatch): Record<string, unknown> {
  return {
    autoApprove: config.autoApprove,
    showFullCommand: config.showFullCommand,
    ...(config.judgeModel === undefined ? {} : { judgeModel: config.judgeModel }),
  };
}
