import { test } from "node:test";
import { expect } from "../../core/tests/helpers/test-expect.ts";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { loadGlobalPolicyConfig } from "../../core/src/policy/config.ts";

import {
  loadPiAdapterConfig,
  PI_ADAPTER_CONFIG_FILENAME,
  persistPiAdapterConfig,
  piAdapterConfigPath,
} from "../src/config.ts";

function fixtureDirectory(): string {
  return mkdtempSync(join(tmpdir(), "safety-core-pi-config-"));
}

function configDirectory(): string {
  const directory = join(fixtureDirectory(), "safety-core");
  mkdirSync(directory, { recursive: true });
  return directory;
}

function writePiConfig(directory: string, value: unknown): string {
  const path = piAdapterConfigPath(directory);
  writeFileSync(path, JSON.stringify(value));
  return path;
}

function writeSharedConfig(directory: string): string {
  const path = join(directory, "config.json");
  writeFileSync(
    path,
    JSON.stringify({
      version: 1,
      policies: [],
      projectPolicies: { mode: "disabled" },
      bashAnalysis: { maxFunctionDepth: 7, maxNestedScriptDepth: 6, maxSteps: 5, maxWorkItems: 4 },
    }),
  );
  return path;
}

test("Pi settings live in their own file beside the shared configuration", () => {
  const directory = configDirectory();
  const shared = writeSharedConfig(directory);
  const piPath = writePiConfig(directory, {
    autoApprove: true,
    judgeModel: "anthropic/claude-haiku",
    showFullCommand: false,
  });

  const loaded = loadGlobalPolicyConfig({ SAFETY_CORE_CONFIG_HOME: join(directory, "..") });
  expect(loaded.path).toBe(shared);
  expect(loaded.configDirectory).toBe(directory);
  expect(piAdapterConfigPath(loaded.configDirectory)).toBe(piPath);
  expect(loadPiAdapterConfig(piPath)).toEqual({
    autoApprove: true,
    judgeModel: "anthropic/claude-haiku",
    showFullCommand: false,
  });
});

test("a missing Pi settings file selects defaults and partial settings keep the documented defaults", () => {
  const directory = configDirectory();
  expect(loadPiAdapterConfig(piAdapterConfigPath(directory))).toEqual({ autoApprove: false, showFullCommand: true });

  writePiConfig(directory, { autoApprove: true });
  expect(loadPiAdapterConfig(piAdapterConfigPath(directory))).toEqual({ autoApprove: true, showFullCommand: true });

  writePiConfig(directory, { showFullCommand: false });
  expect(loadPiAdapterConfig(piAdapterConfigPath(directory))).toEqual({
    autoApprove: false,
    showFullCommand: false,
  });
});

test("malformed Pi settings fail the session instead of silently changing safety behavior", () => {
  const directory = configDirectory();
  const path = piAdapterConfigPath(directory);
  for (const invalid of [
    true,
    [],
    { autoApprove: "true" },
    { judgeModel: "" },
    { showFullCommand: "yes" },
    { showFullCommand: 1 },
    { unknown: true },
    { autoApprove: true, unknown: true },
  ]) {
    writePiConfig(directory, invalid);
    expect(() => loadPiAdapterConfig(path), JSON.stringify(invalid)).toThrow();
  }

  writeFileSync(path, "{");
  expect(() => loadPiAdapterConfig(path)).toThrow();

  writeFileSync(path, "null");
  expect(() => loadPiAdapterConfig(path)).toThrow();
});

test("persists Pi settings into a writable file without touching the shared configuration", () => {
  const directory = configDirectory();
  const shared = writeSharedConfig(directory);
  const path = writePiConfig(directory, { autoApprove: true, judgeModel: "provider/model", showFullCommand: true });
  chmodSync(path, 0o640);
  const sharedBefore = readFileSync(shared, "utf8");

  expect(persistPiAdapterConfig(path, { showFullCommand: false })).toBe(true);
  expect(loadPiAdapterConfig(path)).toEqual({
    autoApprove: true,
    judgeModel: "provider/model",
    showFullCommand: false,
  });
  expect(readFileSync(shared, "utf8")).toBe(sharedBefore);
  expect(statSync(path).mode & 0o777).toBe(0o640);
  expect(readdirSync(directory).sort()).toEqual(["config.json", PI_ADAPTER_CONFIG_FILENAME]);
});

test("clearing the judge model drops the key rather than writing a null", () => {
  const directory = configDirectory();
  const path = writePiConfig(directory, { autoApprove: false, judgeModel: "provider/model", showFullCommand: true });

  expect(persistPiAdapterConfig(path, { judgeModel: undefined })).toBe(true);
  expect(JSON.parse(readFileSync(path, "utf8"))).toEqual({ autoApprove: false, showFullCommand: true });
  expect(loadPiAdapterConfig(path)).toEqual({ autoApprove: false, showFullCommand: true });
});

test("skips symlinked, malformed, and missing settings files without throwing", () => {
  const directory = configDirectory();
  const target = join(directory, "target.json");
  writeFileSync(target, JSON.stringify({ autoApprove: false, showFullCommand: true }));
  const linkedPath = piAdapterConfigPath(directory);
  symlinkSync(target, linkedPath);
  const before = readFileSync(target, "utf8");
  expect(persistPiAdapterConfig(linkedPath, { showFullCommand: false })).toBe(false);
  expect(readFileSync(target, "utf8")).toBe(before);

  const malformed = configDirectory();
  writeFileSync(piAdapterConfigPath(malformed), "{");
  expect(persistPiAdapterConfig(piAdapterConfigPath(malformed), { showFullCommand: false })).toBe(false);

  expect(persistPiAdapterConfig(join(fixtureDirectory(), "missing", "pi.json"), { showFullCommand: false })).toBe(
    false,
  );
});

test("property: 1,024 writable settings files round-trip the toggled command display", () => {
  for (let seed = 0; seed < 1_024; seed++) {
    const directory = configDirectory();
    const value = seed % 2 === 0;
    const path = writePiConfig(directory, { autoApprove: seed % 3 === 0, showFullCommand: !value });

    expect(persistPiAdapterConfig(path, { showFullCommand: value }), `seed ${seed}`).toBe(true);
    const loaded = loadPiAdapterConfig(path);
    expect(loaded.showFullCommand, `seed ${seed}`).toBe(value);
    expect(loaded.autoApprove, `seed ${seed}`).toBe(seed % 3 === 0);
    expect(readdirSync(directory), `seed ${seed}`).toEqual([PI_ADAPTER_CONFIG_FILENAME]);
  }
});
