import { SECRET_EXCEPTIONS, SECRET_PATTERNS } from "../../patterns.js";
import type { NormalizedRedirect } from "../expand.js";
import { isBindingResolvedWord } from "../word-provenance.js";

type SecretRedirectDecision =
  | { readonly kind: "allow"; readonly evidence: { readonly name: "secret-read"; readonly decision: "allow" } }
  | {
      readonly kind: "deny";
      readonly evidence: { readonly name: "secret-read"; readonly decision: "deny"; readonly reason: string };
    };

/** Apply secret input-redirection protection before executable-specific policy. */
export function analyzeSecretRedirectInvocation(invocation: {
  readonly redirects: readonly NormalizedRedirect[];
}): SecretRedirectDecision {
  for (const redirect of invocation.redirects) {
    if (redirect.kind !== "input" || redirect.target?.kind !== "known") {
      continue;
    }
    if (isSecretPath(redirect.target.value)) {
      return deny(
        isBindingResolvedWord(redirect.target)
          ? "bash redirect from a protected secret file"
          : `bash redirect from '${basename(redirect.target.value)}'`,
      );
    }
  }
  return Object.freeze({ kind: "allow", evidence: Object.freeze({ name: "secret-read", decision: "allow" }) });
}

function deny(reason: string): SecretRedirectDecision {
  return Object.freeze({ kind: "deny", evidence: Object.freeze({ name: "secret-read", decision: "deny", reason }) });
}

function isSecretPath(path: string): boolean {
  const name = basename(path);
  return Boolean(name) && !matchesAnyGlob(name, SECRET_EXCEPTIONS) && matchesAnyGlob(name, SECRET_PATTERNS);
}

function basename(path: string): string {
  return path.split("/").filter(Boolean).at(-1) ?? "";
}

function matchesAnyGlob(name: string, patterns: readonly string[]): boolean {
  const lower = name.toLowerCase();
  return patterns.some((pattern) =>
    new RegExp(
      `^${pattern
        .toLowerCase()
        .replace(/[.+?^${}()|[\]\\]/g, "\\$&")
        .replace(/\*/g, ".*")}$`,
    ).test(lower),
  );
}
