import type { BashPolicyEvent, GuardBashPolicy, PolicyDecision } from "../../packages/core/src/policy/types.js";

const BLOCKED_GITHUB_DOMAINS = ["raw.githubusercontent.com", "api.github.com"];
const HTTP_CLIENTS = ["curl", "wget", "http", "httpie", "fetch", "httpx"];
const API_VALUE_OPTIONS = new Set([
  "-R",
  "--repo",
  "--hostname",
  "--input",
  "-H",
  "--header",
  "--cache",
  "-p",
  "--preview",
  "-q",
  "--jq",
  "-t",
  "--template",
  "-X",
  "--method",
  "-f",
  "--raw-field",
  "-F",
  "--field",
]);
const PR_VALUE_OPTIONS = new Set([
  "-t",
  "--title",
  "-b",
  "--body",
  "-F",
  "--body-file",
  "-B",
  "--base",
  "-H",
  "--head",
  "-r",
  "--reviewer",
  "-a",
  "--assignee",
  "-l",
  "--label",
  "-p",
  "--project",
  "-m",
  "--milestone",
  "--recover",
  "-T",
  "--template",
  "--attach",
]);
const GH_COMMAND_VALUE_OPTIONS = new Set([...API_VALUE_OPTIONS, ...PR_VALUE_OPTIONS]);
const GITHUB_GENERIC_HINT = `Prefer native gh commands where possible (always prefer over direct API):
  gh issue list/view  ·  gh pr list/view  ·  gh release list/view
  gh run list/view  ·  gh repo view  ·  gh search issues/repos/code
  gh label list  ·  gh workflow list  ·  gh gist list

Use \`gh api <path>\` only when no native subcommand covers your use case.`;
const RAW_URL_RE = /https?:\/\/raw\.githubusercontent\.com\/([^/\s"']+)\/([^/\s"']+)\/([^/\s"']+)\/([^\s"'#?]+)/i;
const API_URL_RE = /https?:\/\/api\.github\.com(\/[^\s"'#?]*)?/i;

const policy: Omit<GuardBashPolicy, "source" | "evaluate"> & {
  readonly apiVersion: 1;
  evaluate(event: BashPolicyEvent): PolicyDecision;
} = Object.freeze({
  apiVersion: 1,
  layer: "guard",
  select: Object.freeze([...HTTP_CLIENTS, "gh"].map((value) => Object.freeze({ kind: "executable-basename", value }))),
  evaluate,
});

export default policy;

function evaluate(event: BashPolicyEvent): PolicyDecision {
  if (event.kind !== "invocation") {
    return Object.freeze({ kind: "ignore" });
  }
  const executable = event.executableIdentity.qualification === "unknown" ? "" : event.executableIdentity.basename;
  if (executable === "gh") {
    const endpoint = githubApiEndpoint(event);
    return endpoint && isGithubGraphqlEndpoint(endpoint)
      ? deny("gh api GraphQL endpoints are not permitted by the read-only API profile")
      : Object.freeze({ kind: "ignore" });
  }
  if (!HTTP_CLIENTS.includes(executable)) {
    return Object.freeze({ kind: "ignore" });
  }
  for (const argument of event.argv) {
    if (argument.kind === "unknown") {
      const domain = wordHintChunks(event, argument).map(detectBlockedDomain).find(Boolean);
      if (domain) {
        return deny(buildFallbackGithubBlock(domain));
      }
      continue;
    }
    const domain = detectBlockedDomain(argument.value);
    if (domain) {
      return deny(isBindingValue(event, argument.value) ? genericGithubBlock() : buildGithubSuggestion(argument.value));
    }
  }
  return Object.freeze({ kind: "ignore" });
}

function githubApiEndpoint(event: Extract<BashPolicyEvent, { readonly kind: "invocation" }>): string | undefined {
  if (event.executable?.kind !== "known" || event.executable.value.split("/").at(-1) !== "gh") {
    return undefined;
  }
  const args = event.argv.map((argument) => wordHintChunks(event, argument)[0] ?? "safety-core-unresolved-argument");
  const subcommand = findGhSubcommand(args);
  if (subcommand?.name !== "api") {
    return undefined;
  }
  for (let index = subcommand.index + 1; index < args.length; index++) {
    const argument = args[index]!;
    if (API_VALUE_OPTIONS.has(argument)) {
      index++;
      continue;
    }
    if (argument.startsWith("--") && [...API_VALUE_OPTIONS].some((option) => argument.startsWith(`${option}=`))) {
      continue;
    }
    if (
      argument.startsWith("-") &&
      !argument.startsWith("--") &&
      [...API_VALUE_OPTIONS].some((option) => option.length === 2 && argument.startsWith(option) && argument.length > 2)
    ) {
      continue;
    }
    if (!argument.startsWith("-")) {
      const word = event.argv[index];
      const endpoint = word && wordHintChunks(event, word).find(isGithubGraphqlEndpoint);
      if (endpoint) {
        return endpoint;
      }
    }
  }
  return undefined;
}

function findGhSubcommand(args: readonly string[]): { readonly name: string; readonly index: number } | undefined {
  for (let index = 0; index < args.length; index++) {
    const argument = args[index]!;
    if (GH_COMMAND_VALUE_OPTIONS.has(argument)) {
      index++;
      continue;
    }
    if (
      attachedValue(argument, GH_COMMAND_VALUE_OPTIONS) ||
      shortAttachedValue(argument, GH_COMMAND_VALUE_OPTIONS) ||
      argument.startsWith("-")
    ) {
      continue;
    }
    return { name: argument, index };
  }
  return undefined;
}

function attachedValue(argument: string, flags: ReadonlySet<string>): boolean {
  const equals = argument.indexOf("=");
  return equals !== -1 && flags.has(argument.slice(0, equals));
}

function shortAttachedValue(argument: string, flags: ReadonlySet<string>): boolean {
  return [...flags].some((flag) => flag.length === 2 && argument.startsWith(flag) && argument.length > 2);
}

function wordHintChunks(
  event: Extract<BashPolicyEvent, { readonly kind: "invocation" }>,
  word: (typeof event.argv)[number],
): string[] {
  if (word.kind === "known") {
    return [word.value];
  }
  const fragments = word.reason.sourceFragments;
  if (!fragments) {
    const binding = word.reason.variable === undefined ? undefined : event.environment[word.reason.variable];
    return binding?.kind === "known" ? [binding.value] : [];
  }
  const chunks: string[] = [];
  let chunk = "";
  const flush = (): void => {
    if (chunk) {
      chunks.push(chunk);
      chunk = "";
    }
  };
  for (const fragment of fragments) {
    if (fragment.kind === "literal") {
      chunk += fragment.value;
    } else if (fragment.kind === "binding") {
      const binding = event.environment[fragment.variable];
      if (binding?.kind === "known") {
        chunk += binding.value;
      } else if (binding?.kind === "unknown" || (binding === undefined && event.missingBindings === "unknown")) {
        flush();
      }
    } else {
      flush();
    }
  }
  flush();
  return chunks;
}

function isBindingValue(event: Extract<BashPolicyEvent, { readonly kind: "invocation" }>, value: string): boolean {
  return Object.values(event.environment).some(
    (binding) => binding.kind === "known" && binding.value.length > 0 && value.includes(binding.value),
  );
}

function genericGithubBlock(): string {
  return (
    "Blocked: direct GitHub HTTP request detected. Use the native gh command where possible.\n\n" +
    `${GITHUB_GENERIC_HINT}\n\n` +
    "For raw file content, `gh api` is the GitHub CLI fallback because gh has no native file-read subcommand:\n" +
    "  gh api 'repos/<owner>/<repo>/contents/<path>?ref=<ref>' | jq -r '.content' | base64 -d\n\n" +
    "For multiple files, use the native gh repo clone subcommand:\n" +
    "  gh repo clone <owner>/<repo> /tmp/agent/<repo> -- --filter=blob:none"
  );
}

function buildGithubSuggestion(url: string): string {
  const safeUrl = sanitizedBlockedGithubUrl(url);
  return safeUrl.includes("raw.githubusercontent.com") ? buildRawSuggestion(safeUrl) : buildApiSuggestion(safeUrl);
}

function buildRawSuggestion(url: string): string {
  const match = url.match(RAW_URL_RE);
  if (!match) {
    return (
      `Blocked: ${url}\n\n` +
      "Use the GitHub CLI, not direct HTTP. `gh` has no native subcommand for reading one file.\n\n" +
      "For one file, use the GitHub CLI API fallback:\n" +
      "  gh api 'repos/<owner>/<repo>/contents/<path>?ref=<ref>' | jq -r '.content' | base64 -d\n\n" +
      "For multiple files, use the native gh repo clone subcommand:\n" +
      "  gh repo clone <owner>/<repo> /tmp/agent/<repo> -- --filter=blob:none"
    );
  }
  const [, owner, repo, ref, path] = match;
  return (
    `Blocked: ${url}\n\n` +
    "Use the GitHub CLI, not direct HTTP. `gh` has no native subcommand for reading one file.\n\n" +
    "For this one file, use the GitHub CLI API fallback:\n" +
    `  gh api 'repos/${owner}/${repo}/contents/${path}?ref=${ref}' | jq -r '.content' | base64 -d\n\n` +
    "For multiple files, use the native gh repo clone subcommand:\n" +
    `  gh repo clone ${owner}/${repo} /tmp/agent/${repo} -- --filter=blob:none\n` +
    `  # then read files directly from /tmp/agent/${repo}/`
  );
}

function buildApiSuggestion(url: string): string {
  const match = url.match(API_URL_RE);
  const path = match?.[1] ?? "";
  const native = nativeCmdForPath(path);
  if (native) {
    return (
      `Blocked: ${url}\n\n` +
      "Use the native gh command:\n" +
      `  ${native}\n\n` +
      "Only fall back to `gh api` if the native subcommand doesn't suffice:\n" +
      `  gh api '${path}'`
    );
  }
  return `Blocked: ${url}\n\n${GITHUB_GENERIC_HINT}\n\n` + `  gh api '${path}'`;
}

function nativeCmdForPath(path: string): string | null {
  const patterns: Array<[RegExp, (match: RegExpMatchArray) => string]> = [
    [
      /^\/repos\/([^/]+)\/([^/]+)\/issues\/(\d+)/,
      (match) => `gh issue view ${match[3]} --repo ${match[1]}/${match[2]}`,
    ],
    [/^\/repos\/([^/]+)\/([^/]+)\/issues(?:\/|$)/, (match) => `gh issue list --repo ${match[1]}/${match[2]}`],
    [/^\/repos\/([^/]+)\/([^/]+)\/pulls\/(\d+)/, (match) => `gh pr view ${match[3]} --repo ${match[1]}/${match[2]}`],
    [/^\/repos\/([^/]+)\/([^/]+)\/pulls(?:\/|$)/, (match) => `gh pr list --repo ${match[1]}/${match[2]}`],
    [/^\/repos\/([^/]+)\/([^/]+)\/releases\/latest/, (match) => `gh release view --repo ${match[1]}/${match[2]}`],
    [
      /^\/repos\/([^/]+)\/([^/]+)\/releases\/tags\/([^\s/]+)/,
      (match) => `gh release view ${match[3]} --repo ${match[1]}/${match[2]}`,
    ],
    [/^\/repos\/([^/]+)\/([^/]+)\/releases(?:\/|$)/, (match) => `gh release list --repo ${match[1]}/${match[2]}`],
    [
      /^\/repos\/([^/]+)\/([^/]+)\/actions\/runs\/(\d+)/,
      (match) => `gh run view ${match[3]} --repo ${match[1]}/${match[2]}`,
    ],
    [/^\/repos\/([^/]+)\/([^/]+)\/actions\/runs(?:\/|$)/, (match) => `gh run list --repo ${match[1]}/${match[2]}`],
    [
      /^\/repos\/([^/]+)\/([^/]+)\/actions\/workflows(?:\/|$)/,
      (match) => `gh workflow list --repo ${match[1]}/${match[2]}`,
    ],
    [/^\/repos\/([^/]+)\/([^/]+)\/labels(?:\/|$)/, (match) => `gh label list --repo ${match[1]}/${match[2]}`],
    [/^\/repos\/([^/]+)\/([^/]+)$/, (match) => `gh repo view ${match[1]}/${match[2]}`],
    [/^\/search\/issues/, () => "gh search issues <query>"],
    [/^\/search\/repositories/, () => "gh search repos <query>"],
    [/^\/search\/code/, () => "gh search code <query>"],
    [/^\/gists(?:\/|$)/, () => "gh gist list"],
  ];
  try {
    for (const [regex, build] of patterns) {
      const match = path.match(regex);
      if (match) {
        return build(match);
      }
    }
  } catch {
    // Fail open to the generic gh api hint if a suggestion mapping is malformed.
  }
  return null;
}

function buildFallbackGithubBlock(domain: string): string {
  return (
    `Blocked: direct HTTP request to ${domain} detected.\n\n` +
    `${GITHUB_GENERIC_HINT}\n\n` +
    "For raw file content, `gh api` is the GitHub CLI fallback because gh has no native file-read subcommand:\n" +
    "  gh api 'repos/<owner>/<repo>/contents/<path>?ref=<ref>' | jq -r '.content' | base64 -d\n\n" +
    "For multiple files, use the native gh repo clone subcommand:\n" +
    "  gh repo clone <owner>/<repo> /tmp/agent/<repo> -- --filter=blob:none"
  );
}

function detectBlockedDomain(raw: string): string | null {
  try {
    const parsed = new URL(raw);
    const hostname = parsed.hostname.toLowerCase().replace(/\.$/, "");
    if ((parsed.protocol === "http:" || parsed.protocol === "https:") && BLOCKED_GITHUB_DOMAINS.includes(hostname)) {
      return hostname;
    }
  } catch {
    // Arguments may contain a URL alongside flags or other text.
  }
  for (const domain of BLOCKED_GITHUB_DOMAINS) {
    const escaped = domain.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    if (new RegExp(`(?:^|[^a-z0-9.-])${escaped}(?=$|[^a-z0-9.-])`, "i").test(raw)) {
      return domain;
    }
  }
  return null;
}

function isGithubGraphqlEndpoint(endpoint: string): boolean {
  const path = endpoint.replace(/^(?:https?:)?\/\/[^/]+/i, "");
  return /^\/?(?:api\/)?graphql(?:\/|\?|#|$)/i.test(path);
}

/** Retained for a future adapter that exposes WebFetch as a policy event. */
function isBlockedGithubUrl(url: string): boolean {
  return detectBlockedDomain(url) !== null;
}

/** Retained for a future adapter that exposes WebFetch as a policy event. */
// biome-ignore lint/correctness/noUnusedVariables: retained for a future WebFetch policy event.
function checkWebfetchUrl(url: string): string | null {
  return isBlockedGithubUrl(url) ? buildGithubSuggestion(url) : null;
}

function sanitizedBlockedGithubUrl(raw: string): string {
  const domain = detectBlockedDomain(raw);
  if (!domain) {
    return "https://github.com/";
  }
  try {
    const parsed = new URL(raw);
    return `https://${domain}${parsed.pathname || "/"}`;
  } catch {
    return `https://${domain}/`;
  }
}

function deny(reason: string): PolicyDecision {
  return Object.freeze({
    kind: "deny",
    reason: Object.freeze([{ kind: "literal" as const, value: reason }]),
  });
}
