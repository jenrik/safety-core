import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

export interface HashMismatch {
  readonly derivation: string;
  readonly specified: string;
  readonly got: string;
}

export interface NixResult {
  readonly status: number | null;
  readonly stdout: string;
  readonly stderr: string;
}

export type NixRunner = (args: readonly string[], cwd: string) => NixResult;

export interface UpdateFixedOutputHashOptions {
  readonly root: string;
  readonly file?: string;
  readonly attribute?: string;
  readonly installable?: string;
  readonly runner?: NixRunner;
}

export interface UpdateFixedOutputHashResult {
  readonly file: string;
  readonly attribute: string;
  readonly updated: boolean;
  readonly hash: string;
}

const NIX_BUILD_ARGS = [
  "--extra-experimental-features",
  "nix-command flakes",
  "--log-format",
  "internal-json",
  "build",
  "--no-link",
] as const;

// biome-ignore lint/suspicious/noControlCharactersInRegex: Nix colorizes fields with ANSI escapes.
const ANSI_ESCAPE = /\u001b\[[0-9;]*m/gu;
const HASH_MISMATCH =
  /hash mismatch in fixed-output derivation '([^']+)'[\s\S]*?specified:\s*(sha256-[A-Za-z0-9+/=]+)[\s\S]*?got:\s*(sha256-[A-Za-z0-9+/=]+)/u;

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&");
}

function hashAttributePattern(attribute: string): RegExp {
  return new RegExp(`(\\b${escapeRegExp(attribute)}\\s*=\\s*")([^"]*)(")`, "gu");
}

function parseHashMismatchText(text: string): HashMismatch | null {
  const match = text.replace(ANSI_ESCAPE, "").match(HASH_MISMATCH);
  if (match === null) {
    return null;
  }
  return {
    derivation: match[1]!,
    specified: match[2]!,
    got: match[3]!,
  };
}

export function parseNixHashMismatch(output: string): HashMismatch | null {
  const messages: string[] = [];
  for (const line of output.split(/\r?\n/u)) {
    const trimmed = line.trim();
    if (!trimmed.startsWith("@nix ")) {
      continue;
    }
    try {
      const event = JSON.parse(trimmed.slice("@nix ".length)) as {
        action?: unknown;
        msg?: unknown;
        raw_msg?: unknown;
      };
      if (event.action !== "msg") {
        continue;
      }
      for (const candidate of [event.raw_msg, event.msg]) {
        if (typeof candidate === "string") {
          messages.push(candidate);
        }
      }
    } catch {
      // Ignore unrelated or malformed log lines; the plain-text fallback
      // below still handles non-JSON Nix output.
    }
  }

  return parseHashMismatchText(messages.join("\n")) ?? parseHashMismatchText(output);
}

export function readFixedOutputHash(source: string, attribute: string): string | null {
  const matches = [...source.matchAll(hashAttributePattern(attribute))];
  if (matches.length > 1) {
    throw new Error(`fixed-output hash attribute ${attribute} appears more than once`);
  }
  return matches[0]?.[2] ?? null;
}

export function patchFixedOutputHash(source: string, attribute: string, expected: string, replacement: string): string {
  const matches = [...source.matchAll(hashAttributePattern(attribute))];
  if (matches.length === 0) {
    throw new Error(`fixed-output hash attribute ${attribute} was not found`);
  }
  if (matches.length > 1) {
    throw new Error(`fixed-output hash attribute ${attribute} appears more than once`);
  }
  const existing = matches[0]![2]!;
  if (existing !== expected) {
    throw new Error(`fixed-output hash attribute ${attribute} is ${existing}, expected ${expected}`);
  }
  if (existing === replacement) {
    return source;
  }
  return source.replace(
    hashAttributePattern(attribute),
    (_match: string, prefix: string, _value: string, suffix: string) => `${prefix}${replacement}${suffix}`,
  );
}

function defaultNixRunner(args: readonly string[], cwd: string): NixResult {
  const result = spawnSync("nix", [...args], {
    cwd,
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error !== undefined) {
    throw new Error(`failed to run nix: ${result.error.message}`);
  }
  return {
    status: result.status,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
  };
}

function failureOutput(result: NixResult): string {
  return [result.stdout, result.stderr].filter((part) => part.length > 0).join("\n");
}

export function updateFixedOutputHash(options: UpdateFixedOutputHashOptions): UpdateFixedOutputHashResult {
  const file = options.file ?? "package.nix";
  const attribute = options.attribute ?? "npmDepsHash";
  const installable = options.installable ?? ".#npmDeps";
  const runner = options.runner ?? defaultNixRunner;
  const filePath = resolve(options.root, file);
  const source = readFileSync(filePath, "utf8");
  const current = readFixedOutputHash(source, attribute);
  if (current === null) {
    throw new Error(`${file} has no ${attribute} fixed-output hash`);
  }

  const build = (): NixResult => runner([...NIX_BUILD_ARGS, installable], options.root);
  const initial = build();
  if (initial.status === 0) {
    return { file, attribute, updated: false, hash: current };
  }

  const mismatch = parseNixHashMismatch(failureOutput(initial));
  if (mismatch === null) {
    throw new Error(`nix build ${installable} failed without a fixed-output hash mismatch:\n${failureOutput(initial)}`);
  }
  if (mismatch.specified !== current) {
    throw new Error(
      `Nix reported expected hash ${mismatch.specified} for ${installable}, but ${file} declares ${current} (${attribute})`,
    );
  }
  if (mismatch.got === current) {
    throw new Error(`Nix reported a hash mismatch for ${installable}, but the replacement hash equals ${current}`);
  }

  const updatedSource = patchFixedOutputHash(source, attribute, current, mismatch.got);
  writeFileSync(filePath, updatedSource);

  const verification = build();
  if (verification.status !== 0) {
    const verificationMismatch = parseNixHashMismatch(failureOutput(verification));
    const detail = verificationMismatch
      ? `Nix expected ${verificationMismatch.got} instead of ${verificationMismatch.specified}`
      : failureOutput(verification);
    throw new Error(`nix build ${installable} failed after updating ${attribute}: ${detail}`);
  }

  return { file, attribute, updated: true, hash: mismatch.got };
}

function cliRoot(): string {
  const index = process.argv.indexOf("--root");
  if (index === -1) {
    return process.cwd();
  }
  const value = process.argv[index + 1];
  if (value === undefined) {
    throw new Error("--root requires a directory argument");
  }
  return resolve(value);
}

if (import.meta.main) {
  try {
    const result = updateFixedOutputHash({ root: cliRoot() });
    if (result.updated) {
      console.log(`Updated ${result.attribute} in ${result.file} to ${result.hash}`);
    } else {
      console.log(`${result.attribute} in ${result.file} is up to date (${result.hash})`);
    }
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
