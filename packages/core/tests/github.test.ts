import { test } from "node:test";
import { expect } from "./helpers/test-expect.ts";
import githubPolicy from "../../../policies/code/github-http.policy.ts";
import type { BindingValue } from "../src/bash/environment.ts";
import { fromInitialEnvironment } from "../src/bash/environment.ts";
import { expandWord, type ResolvedWord } from "../src/bash/expand.ts";
import type { BashPolicyEvent, PolicyDecision } from "../src/policy/types.ts";

function invocation(
  executable: string,
  argv: readonly ResolvedWord[],
  environment: Readonly<Record<string, BindingValue>> = {},
): BashPolicyEvent {
  const basename = executable.split("/").at(-1)!;
  return {
    kind: "invocation",
    executable: { kind: "known", value: executable },
    executionTarget: "external-path",
    executableIdentity: {
      qualification: "incomplete",
      spelling: executable,
      basename,
      chain: [],
      failure: { kind: "not-found" },
    },
    argv,
    environment,
    missingBindings: "unset",
    redirects: [],
    assignments: {},
    span: { start: 0, end: 1 },
    provenance: { route: ["direct"] },
    inPipeline: false,
    processEffect: "none",
  };
}

function known(value: string): ResolvedWord {
  return { kind: "known", value };
}

function reason(decision: PolicyDecision): string {
  if (decision.kind !== "deny") {
    throw new Error(`expected a denial, got ${decision.kind}`);
  }
  return decision.reason.map((part) => String(part.value)).join("");
}

function expandedWord(source: string, environment: Record<string, string> = {}): ResolvedWord {
  return expandWord(
    { kind: "word", text: source, span: { start: 0, end: source.length } },
    fromInitialEnvironment(environment),
  );
}

test("raw GitHub steering distinguishes the gh API fallback from native subcommands", () => {
  const suggestion = reason(
    githubPolicy.evaluate(
      invocation("curl", [
        known(
          "https://raw.githubusercontent.com/NixOS/nixpkgs/0954f7ee2f6bb3dc7d4e3d0d8bcb8fd4bde4cfc5/pkgs/by-name/pi/pi-coding-agent/package.nix",
        ),
      ]),
    ),
  );

  expect(suggestion).toContain("Use the GitHub CLI, not direct HTTP.");
  expect(suggestion).toContain("`gh` has no native subcommand for reading one file");
  expect(suggestion).toContain(
    "gh api 'repos/NixOS/nixpkgs/contents/pkgs/by-name/pi/pi-coding-agent/package.nix?ref=0954f7ee2f6bb3dc7d4e3d0d8bcb8fd4bde4cfc5'",
  );
  expect(suggestion).toContain("gh repo clone NixOS/nixpkgs /tmp/agent/nixpkgs -- --filter=blob:none");
  expect(suggestion).not.toContain("git clone");
});

test("property: raw GitHub steering preserves every parsed route across 1,024 URLs", () => {
  for (let seed = 0; seed < 1_024; seed++) {
    const owner = `owner-${seed.toString(36)}`;
    const repo = `repo-${(seed * 17).toString(36)}`;
    const ref = `ref-${(seed * 31).toString(36)}`;
    const path = `nested-${seed % 7}/file-${seed.toString(36)}.nix`;
    const suggestion = reason(
      githubPolicy.evaluate(
        invocation("curl", [known(`https://raw.githubusercontent.com/${owner}/${repo}/${ref}/${path}`)]),
      ),
    );

    expect(suggestion, `seed ${seed}`).toContain(`gh api 'repos/${owner}/${repo}/contents/${path}?ref=${ref}'`);
    expect(suggestion, `seed ${seed}`).toContain(
      `gh repo clone ${owner}/${repo} /tmp/agent/${repo} -- --filter=blob:none`,
    );
    expect(suggestion, `seed ${seed}`).not.toContain("git clone");
  }
});

test("blocks a globbed GitHub URL using the generic unresolved-word hint", () => {
  const suggestion = reason(
    githubPolicy.evaluate(invocation("curl", [expandedWord("https://api.github.com/graphql?query=*")])),
  );

  expect(suggestion).toContain("Blocked: direct HTTP request to api.github.com detected.");
  expect(suggestion).toContain("Prefer native gh commands");
  expect(suggestion).not.toContain("query=");
});

test("does not copy bound URL values into policy denial diagnostics", () => {
  const secret = "canary-query-token";
  const url = `https://api.github.com/user?token=${secret}`;
  const suggestion = reason(
    githubPolicy.evaluate(
      invocation("curl", [known(url)], {
        URL: { kind: "known", value: url },
      }),
    ),
  );

  expect(suggestion).toContain("Blocked: direct GitHub HTTP request detected.");
  expect(suggestion).not.toContain(secret);
});

test("property: GraphQL routes are denied across gh global/API option placement", () => {
  const endpoints = ["graphql", "/graphql", "graphql#section", "https://github.example.test/API/GRAPHQL?query=x"];
  for (const endpoint of endpoints) {
    for (const args of [
      ["api", endpoint, "-X", "GET"],
      ["api", "-XGET", endpoint],
      ["-R", "acme/widgets", "api", endpoint],
      ["api", "-R", "acme/widgets", endpoint],
      ["api", "--hostname", "github.com", endpoint],
      ["--method=GET", "api", endpoint],
    ]) {
      expect(githubPolicy.evaluate(invocation("gh", args.map(known))), args.join(" ")).toMatchObject({ kind: "deny" });
    }
  }
});

test("does not block hostname lookalikes", () => {
  for (const url of [
    "https://notapi.github.com/user",
    "https://api.github.com.example/user",
    "https://api.github.com-/user",
  ]) {
    expect(githubPolicy.evaluate(invocation("curl", [known(url)])), url).toEqual({ kind: "ignore" });
  }
});

test("limits the policy to HTTP clients and gh GraphQL endpoints", () => {
  expect(githubPolicy.evaluate(invocation("echo", [known("https://api.github.com/user")]))).toEqual({ kind: "ignore" });
  expect(githubPolicy.evaluate(invocation("wget", [known("https://api.github.com/user")]))).toMatchObject({
    kind: "deny",
  });
});

test("uses a generic fallback for incomplete domain hints", () => {
  const url = "https://raw.githubusercontent.com/NixOS/nixpkgs/main";
  const suggestion = reason(
    githubPolicy.evaluate(
      invocation("curl", [expandedWord("$URL?query=*", { URL: url })], {
        URL: { kind: "known", value: url },
      }),
    ),
  );

  expect(suggestion).toContain("Blocked: direct HTTP request to raw.githubusercontent.com detected.");
  expect(suggestion).toContain("gh repo clone <owner>/<repo>");
});
