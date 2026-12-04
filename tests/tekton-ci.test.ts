import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const root = resolve(import.meta.dir, "..");
const pipeline = readFileSync(resolve(root, ".tekton/ci.yaml"), "utf8");
const preCommit = readFileSync(resolve(root, ".pre-commit-config.yaml"), "utf8");

const configuredHookIds = [...preCommit.matchAll(/^\s+- id: ([\w-]+)$/gm)].map((match) => match[1]!);
const matrixHookIds = [...pipeline.matchAll(/^          - ([\w-]+)$/gm)].map((match) => match[1]!);

describe("Tekton lint pipeline", () => {
  test("runs every configured pre-commit hook in its parallel matrix", () => {
    expect(matrixHookIds).toEqual(configuredHookIds);
    expect(new Set(matrixHookIds).size).toBe(matrixHookIds.length);
  });

  test("does not pass the matrix parameter twice", () => {
    expect(pipeline).not.toContain("value: $(params.lint-id)\n        taskSpec:");
  });

  test("uses Pipelines as Code status reporting without exposing a write token to lint code", () => {
    expect(pipeline).toContain('pipelinesascode.tekton.dev/on-event: "[pull_request, push]"');
    expect(pipeline).not.toContain("FORGEJO_TOKEN");
    expect(pipeline).not.toContain("Authorization: token");
    expect(pipeline).not.toContain("secretKeyRef");
    expect(pipeline).not.toContain("/statuses/");
    expect(pipeline).toContain('git config --global --add safe.directory "$PWD"');
    expect(pipeline).toContain('pre-commit run "$lint_id" --all-files');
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

  test("property: every configured hook runs in the token-free lint matrix", () => {
    for (const lintId of configuredHookIds) {
      const task = pipeline.replaceAll("$(params.lint-id)", lintId);
      expect(matrixHookIds).toContain(lintId);
      expect(task).toContain(`lint_id='${lintId}'`);
      expect(task).toContain('pre-commit run "$lint_id" --all-files');
      expect(task).not.toContain("FORGEJO_TOKEN");
    }
  });
});
