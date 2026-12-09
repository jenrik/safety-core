import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const root = resolve(import.meta.dir, "../../..");
const pipeline = readFileSync(resolve(root, ".tekton/ci.yaml"), "utf8");
const preCommit = readFileSync(resolve(root, ".pre-commit-config.yaml"), "utf8");

const configuredHookIds = [...preCommit.matchAll(/^\s+- id: ([\w-]+)$/gm)].map((match) => match[1]!);

describe("Tekton lint pipeline", () => {
  test("builds the grammar with Nix and installs project dependencies before all hooks", () => {
    expect(configuredHookIds.length).toBeGreaterThan(0);
    expect(pipeline).toContain('export NIX_CONFIG="experimental-features = nix-command flakes"');
    expect(pipeline).toContain('printf "%s\\n" "$PATH" > /tmp/tekton-path');
    expect(pipeline).toContain("IFS= read -r PATH < /tmp/tekton-path");
    expect(pipeline).toContain("nix --extra-experimental-features 'nix-command flakes' build .#default");
    expect(pipeline).toContain("cp /tmp/safety-core-build/tree-sitter-bash.wasm packages/core/tree-sitter-bash.wasm");
    expect(pipeline).toContain('export SAFETY_CORE_DEV_ROOT="$PWD"');
    expect(pipeline).toContain("bun install --no-save");
    expect(pipeline).not.toContain("node install.js");
    expect(pipeline).toContain("pre-commit run --all-files");
    expect(pipeline.indexOf("nix --extra-experimental-features 'nix-command flakes' build .#default")).toBeLessThan(
      pipeline.indexOf("cp /tmp/safety-core-build/tree-sitter-bash.wasm packages/core/tree-sitter-bash.wasm"),
    );
    expect(
      pipeline.indexOf("cp /tmp/safety-core-build/tree-sitter-bash.wasm packages/core/tree-sitter-bash.wasm"),
    ).toBeLessThan(pipeline.indexOf("bun install --no-save"));
    expect(pipeline.indexOf('printf "%s\\n" "$PATH" > /tmp/tekton-path')).toBeLessThan(
      pipeline.indexOf("bun install --no-save"),
    );
    expect(pipeline.indexOf("bun install --no-save")).toBeLessThan(
      pipeline.indexOf("IFS= read -r PATH < /tmp/tekton-path"),
    );
    expect(pipeline.indexOf("IFS= read -r PATH < /tmp/tekton-path")).toBeLessThan(
      pipeline.indexOf("pre-commit run --all-files"),
    );
    expect(pipeline.indexOf('export SAFETY_CORE_DEV_ROOT="$PWD"')).toBeLessThan(
      pipeline.indexOf("pre-commit run --all-files"),
    );
  });

  test("uses Pipelines as Code status reporting without exposing a write token to lint code", () => {
    expect(pipeline).toContain('pipelinesascode.tekton.dev/on-event: "[pull_request, push]"');
    expect(pipeline).not.toContain("FORGEJO_TOKEN");
    expect(pipeline).not.toContain("Authorization: token");
    expect(pipeline).not.toContain("secretKeyRef");
    expect(pipeline).not.toContain("/statuses/");
    expect(pipeline).toContain('git config --global --add safe.directory "$PWD"');
    expect(pipeline).toContain("pre-commit run --all-files");
  });

  test("resolves Artifact Hub git-clone 1.7.1 from its bundle", () => {
    expect(pipeline).toContain("resolver: bundles");
    expect(pipeline).toContain("ghcr.io/tektoncd-catalog/git-clone/bundle:v1.7.1");
    expect(pipeline).toContain("value: git-clone");
    expect(pipeline).not.toContain("pipelinesascode.tekton.dev/task:");
    expect(pipeline).not.toContain("raw.githubusercontent.com");
    expect(pipeline).toContain("workspace: basic-auth");
  });

  test("property: checkout and lint share the PVC-backed source workspace", () => {
    expect(pipeline).toContain("volumeClaimTemplate:");
    expect(pipeline).not.toContain("emptyDir: {}");
    expect(pipeline).toContain("fsGroup: 65532");
    for (const taskName of ["checkout", "lint"]) {
      expect(pipeline.slice(pipeline.indexOf(`- name: ${taskName}\n`))).toContain("workspace: source");
    }
  });

  test("property: every configured hook is covered by the all-files invocation", () => {
    for (const lintId of configuredHookIds) {
      expect(preCommit).toContain(`- id: ${lintId}`);
      expect(pipeline).toContain("pre-commit run --all-files");
      expect(pipeline).not.toContain("FORGEJO_TOKEN");
    }
  });
});
