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

  test("uses Pipelines as Code status reporting without exposing a write token to lint code", () => {
    expect(pipeline).toContain('pipelinesascode.tekton.dev/on-event: "[pull_request, push]"');
    expect(pipeline).not.toContain("FORGEJO_TOKEN");
    expect(pipeline).not.toContain("Authorization: token");
    expect(pipeline).not.toContain("secretKeyRef");
    expect(pipeline).not.toContain("/statuses/");
    expect(pipeline).toContain('pre-commit run "$lint_id" --all-files');
  });

  test("fetches the clone task from a pinned manifest instead of the retired Hub API", () => {
    expect(pipeline).toContain(
      'pipelinesascode.tekton.dev/task: "https://raw.githubusercontent.com/tektoncd/catalog/c9818f3dcecde0bc48b88749675eb13f0d314707/task/git-clone/0.9/git-clone.yaml"',
    );
    expect(pipeline).toContain("workspace: basic-auth");
    expect(pipeline).not.toContain("[git-clone:0.9]");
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
