import { afterEach, describe, test } from "node:test";
import { expect } from "./helpers/test-expect.ts";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  type NixResult,
  parseNixHashMismatch,
  patchFixedOutputHash,
  readFixedOutputHash,
  updateFixedOutputHash,
} from "../../../scripts/update-fixed-output-hashes.ts";

const fixtures: string[] = [];

function sri(fill: string): string {
  return `sha256-${fill.repeat(43)}=`;
}

function fixture(source: string): string {
  const root = mkdtempSync(join(tmpdir(), "safety-core-update-hashes-"));
  fixtures.push(root);
  writeFileSync(join(root, "package.nix"), source);
  return root;
}

function packageSource(hash: string, other = sri("Z")): string {
  return `{
  nodeModules = buildNpmPackage {
    pname = "safety-core-deps";
    npmDepsHash = "${hash}";
    dontNpmBuild = true;
  };
  otherHash = "${other}";
}
`;
}

function mismatchMessage(specified: string, got: string, derivation = "/nix/store/test-npm-deps.drv"): string {
  return `error: build of '${derivation}' failed: hash mismatch in fixed-output derivation '${derivation}':
         specified: ${specified}
            got:    ${got}`;
}

function mismatchJson(specified: string, got: string, ansi = false): string {
  const message = mismatchMessage(specified, got);
  const decorated = ansi
    ? message
        .replace("specified: ", "specified: \u001b[35;1m")
        .replace(specified, `${specified}\u001b[0m`)
        .replace("got:    ", "got:    \u001b[35;1m")
        .replace(got, `${got}\u001b[0m`)
    : message;
  return [
    `@nix ${JSON.stringify({ action: "start", id: 1, text: "building" })}`,
    `@nix ${JSON.stringify({ action: "msg", level: 0, msg: decorated })}`,
    `@nix ${JSON.stringify({ action: "stop", id: 1 })}`,
  ].join("\n");
}

function result(status: number | null, stdout = "", stderr = ""): NixResult {
  return { status, stdout, stderr };
}

afterEach(() => {
  while (fixtures.length > 0) {
    rmSync(fixtures.pop()!, { force: true, recursive: true });
  }
});

describe("Nix fixed-output hash mismatch parsing", () => {
  test("reads the hash from a machine-readable internal-json log line", () => {
    const oldHash = sri("A");
    const newHash = sri("B");
    expect(parseNixHashMismatch(mismatchJson(oldHash, newHash, true))).toEqual({
      derivation: "/nix/store/test-npm-deps.drv",
      specified: oldHash,
      got: newHash,
    });
  });

  test("supports raw_msg payloads and ANSI-decorated plain stderr", () => {
    const oldHash = sri("C");
    const newHash = sri("D");
    const raw = `@nix ${JSON.stringify({ action: "msg", raw_msg: mismatchMessage(oldHash, newHash) })}`;
    expect(parseNixHashMismatch(raw)).toMatchObject({ specified: oldHash, got: newHash });
    expect(parseNixHashMismatch(`\u001b[31;1m${mismatchMessage(oldHash, newHash)}\u001b[0m`)).toMatchObject({
      specified: oldHash,
      got: newHash,
    });
  });

  test("returns null for successful or unrelated logs", () => {
    expect(parseNixHashMismatch('@nix {"action":"msg","msg":"building package"}')).toBeNull();
    expect(parseNixHashMismatch("@nix {not-json}\nerror: network unavailable")).toBeNull();
  });

  test("property: extracts every generated SRI hash pair from JSON and plain logs", () => {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let state = 0x51a7e5;
    const next = (): number => {
      state = (state * 1664525 + 1013904223) >>> 0;
      return state;
    };
    const hash = (): string => {
      let value = "";
      for (let index = 0; index < 43; index++) {
        value += alphabet[next() % alphabet.length];
      }
      return `sha256-${value}=`;
    };

    for (let index = 0; index < 128; index++) {
      const specified = hash();
      const got = sri("E");
      expect(parseNixHashMismatch(mismatchJson(specified, got, index % 2 === 0)), `case ${index}`).toEqual({
        derivation: "/nix/store/test-npm-deps.drv",
        specified,
        got,
      });
      expect(parseNixHashMismatch(mismatchMessage(specified, got)), `plain case ${index}`).toEqual({
        derivation: "/nix/store/test-npm-deps.drv",
        specified,
        got,
      });
    }
  });
});

describe("patching fixed-output hashes in Nix sources", () => {
  test("replaces only the requested attribute and preserves formatting", () => {
    const oldHash = sri("A");
    const newHash = sri("B");
    const other = sri("Z");
    const source = `# keep this comment\n{\n  npmDepsHash   =\n    "${oldHash}";\n  otherHash = "${other}";\n}\n`;
    const updated = patchFixedOutputHash(source, "npmDepsHash", oldHash, newHash);

    expect(readFixedOutputHash(updated, "npmDepsHash")).toBe(newHash);
    expect(readFixedOutputHash(updated, "otherHash")).toBe(other);
    expect(updated).toContain(`npmDepsHash   =\n    "${newHash}";`);
    expect(updated).toContain("# keep this comment");
  });

  test("rejects missing, duplicate, and unexpected current hashes", () => {
    const oldHash = sri("A");
    const newHash = sri("B");
    expect(() => patchFixedOutputHash(`{ other = "${oldHash}"; }`, "npmDepsHash", oldHash, newHash)).toThrow(
      "not found",
    );
    expect(() =>
      patchFixedOutputHash(
        `{ npmDepsHash = "${oldHash}"; npmDepsHash = "${oldHash}"; }`,
        "npmDepsHash",
        oldHash,
        newHash,
      ),
    ).toThrow("more than once");
    expect(() => patchFixedOutputHash(packageSource(oldHash), "npmDepsHash", sri("C"), newHash)).toThrow(
      `is ${oldHash}, expected ${sri("C")}`,
    );
  });

  test("property: patching is localized and idempotent across generated hashes and spacing", () => {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let state = 0x9e3779b9;
    const next = (): number => {
      state = (state * 1103515245 + 12345) >>> 0;
      return state;
    };
    for (let index = 0; index < 128; index++) {
      let oldValue = "";
      let newValue = "";
      for (let charIndex = 0; charIndex < 43; charIndex++) {
        oldValue += alphabet[next() % alphabet.length];
        newValue += alphabet[next() % alphabet.length];
      }
      const oldHash = `sha256-${oldValue}=`;
      const newHash = `sha256-${newValue}=`;
      const otherHash = sri(index % 2 === 0 ? "X" : "Y");
      const spaces = " ".repeat(index % 4);
      const newlines = index % 3 === 0 ? "\n" : "";
      const source = `{\n  npmDepsHash${spaces}=${newlines}${spaces}"${oldHash}";\n  otherHash = "${otherHash}";\n}\n`;
      const updated = patchFixedOutputHash(source, "npmDepsHash", oldHash, newHash);

      expect(readFixedOutputHash(updated, "npmDepsHash"), `case ${index}`).toBe(newHash);
      expect(readFixedOutputHash(updated, "otherHash"), `case ${index}`).toBe(otherHash);
      expect(patchFixedOutputHash(updated, "npmDepsHash", newHash, newHash), `idempotent ${index}`).toBe(updated);
    }
  });
});

describe("fixed-output hash updater", () => {
  test("patches the hash reported by Nix and verifies the updated derivation", () => {
    const oldHash = sri("A");
    const newHash = sri("B");
    const other = sri("Z");
    const root = fixture(packageSource(oldHash, other));
    const calls: readonly string[][] = [];
    const runner = (args: readonly string[], cwd: string): NixResult => {
      expect(cwd).toBe(root);
      (calls as string[][]).push([...args]);
      return calls.length === 1
        ? result(1, "", mismatchJson(oldHash, newHash, true))
        : result(0, "/nix/store/test-npm-deps\n");
    };

    expect(updateFixedOutputHash({ root, runner })).toEqual({
      file: "package.nix",
      attribute: "npmDepsHash",
      updated: true,
      hash: newHash,
    });
    const text = readFileSync(join(root, "package.nix"), "utf8");
    expect(readFixedOutputHash(text, "npmDepsHash")).toBe(newHash);
    expect(readFixedOutputHash(text, "otherHash")).toBe(other);
    expect(calls).toHaveLength(2);
    expect(calls.every((args) => args.at(-1) === ".#npmDeps")).toBe(true);
    expect(calls.every((args) => args.includes("internal-json"))).toBe(true);
  });

  test("is a no-op when Nix accepts the current hash", () => {
    const oldHash = sri("A");
    const source = packageSource(oldHash);
    const root = fixture(source);
    const calls: string[][] = [];
    const runner = (args: readonly string[]): NixResult => {
      calls.push([...args]);
      return result(0, "/nix/store/test-npm-deps\n");
    };

    expect(updateFixedOutputHash({ root, runner })).toEqual({
      file: "package.nix",
      attribute: "npmDepsHash",
      updated: false,
      hash: oldHash,
    });
    expect(calls).toHaveLength(1);
    expect(readFileSync(join(root, "package.nix"), "utf8")).toBe(source);
  });

  test("does not modify the source when Nix fails for an unrelated reason", () => {
    const source = packageSource(sri("A"));
    const root = fixture(source);
    const runner = (): NixResult => result(1, "", "error: network unavailable");

    expect(() => updateFixedOutputHash({ root, runner })).toThrow("failed without a fixed-output hash mismatch");
    expect(readFileSync(join(root, "package.nix"), "utf8")).toBe(source);
  });

  test("refuses to patch when Nix reports a different specified hash", () => {
    const source = packageSource(sri("A"));
    const root = fixture(source);
    const runner = (): NixResult => result(1, "", mismatchJson(sri("C"), sri("B")));

    expect(() => updateFixedOutputHash({ root, runner })).toThrow("but package.nix declares");
    expect(readFileSync(join(root, "package.nix"), "utf8")).toBe(source);
  });

  test("fails loudly when verification after patching still does not build", () => {
    const oldHash = sri("A");
    const newHash = sri("B");
    const root = fixture(packageSource(oldHash));
    let callCount = 0;
    const runner = (): NixResult => {
      callCount++;
      return callCount === 1 ? result(1, "", mismatchJson(oldHash, newHash)) : result(1, "", "error: fetch failed");
    };

    expect(() => updateFixedOutputHash({ root, runner })).toThrow("failed after updating npmDepsHash");
    expect(callCount).toBe(2);
  });

  test("property: updater patches every generated stale hash in both log formats", () => {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let state = 0x243f6a88;
    const next = (): number => {
      state = (state * 22695477 + 1) >>> 0;
      return state;
    };
    for (let index = 0; index < 64; index++) {
      let oldValue = "";
      let newValue = "";
      for (let charIndex = 0; charIndex < 43; charIndex++) {
        oldValue += alphabet[next() % alphabet.length];
        newValue += alphabet[next() % alphabet.length];
      }
      const oldHash = `sha256-${oldValue}=`;
      const newHash = `sha256-${newValue}=`;
      const root = fixture(packageSource(oldHash));
      let calls = 0;
      const runner = (): NixResult => {
        calls++;
        if (calls === 1) {
          return result(
            1,
            "",
            index % 2 === 0 ? mismatchJson(oldHash, newHash, true) : mismatchMessage(oldHash, newHash),
          );
        }
        return result(0, "/nix/store/test-npm-deps\n");
      };

      const update = updateFixedOutputHash({ root, runner });
      expect(update.hash, `case ${index}`).toBe(newHash);
      expect(update.updated, `case ${index}`).toBe(true);
      expect(readFixedOutputHash(readFileSync(join(root, "package.nix"), "utf8"), "npmDepsHash")).toBe(newHash);
    }
  });
});
