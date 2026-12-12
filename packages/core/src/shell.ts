// Shell parsing for the LLM safety hook.
//
// Uses tree-sitter-bash for accurate shell parsing. Parser initialization is a
// deployment boundary; policy evaluation must never silently run without it.

import { existsSync, statSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Language, Parser, Node as SyntaxNode } from "web-tree-sitter";
import type {
  BashAssignment,
  BashCommand,
  BashCoproc,
  BashGroup,
  BashIf,
  BashList,
  BashParseFailure,
  BashProgram,
  BashRedirect,
  BashStatement,
  BashTime,
  BashWord,
  SourceSpan,
} from "./bash/cst.js";

// ─── Parser initialisation ──────────────────────────────────────────────────

let bashParser: Parser | null = null;
let initPromise: Promise<void> | null = null;
let initializationFailure: BashParserFailure | null = null;

export class BashParserFailure extends Error {
  readonly code = "SAFETY_CORE_BASH_PARSER_FAILURE";

  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "BashParserFailure";
  }
}

/**
 * Initialise the tree-sitter bash parser. Must be called once before
 * parsing. `wasmDir` should point to a directory containing:
 *   - tree-sitter-bash.wasm        (the bash grammar)
 *   - node_modules/web-tree-sitter/web-tree-sitter.wasm   (the runtime)
 *
 * Idempotent — subsequent calls return the existing parser.
 */
export async function initBashParser(
  wasmDir: string,
  grammarPath = `${wasmDir}/tree-sitter-bash.wasm`,
  runtimePath = `${wasmDir}/node_modules/web-tree-sitter/web-tree-sitter.wasm`,
): Promise<void> {
  if (bashParser) {
    return;
  }
  if (initPromise) {
    return initPromise;
  }

  initPromise = (async () => {
    try {
      // Initialise the tree-sitter runtime, pointing at our bundled WASM.
      await Parser.init({
        locateFile(): string {
          return runtimePath;
        },
      });

      const BashLang = await Language.load(grammarPath);
      bashParser = new Parser();
      bashParser.setLanguage(BashLang);
    } catch (cause) {
      initializationFailure = new BashParserFailure(
        "Bash parser initialization failed; safety-core cannot start without its packaged parser",
        { cause },
      );
      throw initializationFailure;
    }
  })();

  return initPromise;
}

export interface BundledBashAssets {
  readonly grammarPath: string;
  readonly runtimePath: string;
}

/**
 * Resolve assets independently: core owns the grammar while normal Node module
 * resolution owns the runtime. This supports source, packed-core, and bundled
 * adapter layouts without duplicating either asset.
 */
export function resolveBundledBashAssets(moduleUrl = import.meta.url, runtimePath?: string): BundledBashAssets {
  const { pathname, protocol } = new URL(moduleUrl);
  if (protocol !== "file:") {
    throw new BashParserFailure(`Bash parser assets require a file URL, received ${moduleUrl}`);
  }

  const requireFromModule = createRequire(moduleUrl);
  let coreEntrypoint: string | undefined;
  try {
    coreEntrypoint = requireFromModule.resolve("@safety-core/core");
  } catch {
    // Standalone bundles do not have a core package boundary.
  }
  const resolvedRuntimePath =
    runtimePath ?? createRequire(coreEntrypoint ?? moduleUrl).resolve("web-tree-sitter/web-tree-sitter.wasm");

  if (coreEntrypoint) {
    const grammarPath = join(dirname(coreEntrypoint), "..", "tree-sitter-bash.wasm");
    if (existsSync(grammarPath)) {
      return Object.freeze({ grammarPath, runtimePath: resolvedRuntimePath });
    }
  }

  let dir = dirname(fileURLToPath(moduleUrl));
  for (let i = 0; i < 10; i++) {
    for (const grammarPath of [
      join(dir, "tree-sitter-bash.wasm"),
      join(dir, "packages", "core", "tree-sitter-bash.wasm"),
    ]) {
      if (existsSync(grammarPath)) {
        return Object.freeze({ grammarPath, runtimePath: resolvedRuntimePath });
      }
    }
    const parent = dirname(dir);
    if (parent === dir) {
      break;
    }
    dir = parent;
  }

  throw new BashParserFailure(`Bash parser grammar could not be resolved from ${pathname}`);
}

/** Initialise using parser assets resolved from this core or adapter module. */
export function initBundledBashParser(moduleUrl = import.meta.url): Promise<void> {
  const { grammarPath, runtimePath } = resolveBundledBashAssets(moduleUrl);
  return initBashParser(dirname(grammarPath), grammarPath, runtimePath);
}

/** True once the Bash AST parser is available for policy checks. */
export function isBashParserInitialized(): boolean {
  return bashParser !== null;
}

/** Crash rather than evaluating restrictive policy with no parser. */
export function assertBashParserInitialized(): void {
  getInitializedBashParser();
}

function getInitializedBashParser(): Parser {
  if (bashParser) {
    return bashParser;
  }
  throw (
    initializationFailure ??
    new BashParserFailure("Bash parser was not initialized before safety-core policy evaluation")
  );
}

export function isBashParserFailure(error: unknown): error is BashParserFailure {
  return (
    error instanceof BashParserFailure ||
    (typeof error === "object" && error !== null && "code" in error && error.code === "SAFETY_CORE_BASH_PARSER_FAILURE")
  );
}

/**
 * Discover the WASM directory from the path of the calling module
 * (usually `import.meta.url`). Walks up from `moduleUrl` looking for
 * the characteristic files, stopping at the directory root or filesystem
 * boundary.
 *
 * Layout assumptions (both in Nix store and esbuild bundle):
 *   <root>/
 *     tree-sitter-bash.wasm
 *     node_modules/web-tree-sitter/web-tree-sitter.wasm
 */
export function discoverWasmDir(moduleUrl: string): string {
  const { pathname, protocol } = new URL(moduleUrl);
  if (protocol !== "file:") {
    // Fallback for non-file URLs (shouldn't happen in practice).
    return pathname.slice(0, pathname.lastIndexOf("/"));
  }

  // Walk up from the module file looking for the directory that contains
  // tree-sitter-bash.wasm.  The layout always places this WASM at the root.
  let dir = pathname;
  // Strip filename, getting the directory.
  const slash = dir.lastIndexOf("/");
  if (slash > 0) {
    dir = dir.slice(0, slash);
  }

  for (let i = 0; i < 10; i++) {
    if (!dir || dir === "/") {
      break;
    }
    // This directory is the root if it contains tree-sitter-bash.wasm.
    // node_modules/ is always a sibling at the same root, but we use
    // tree-sitter-bash.wasm as the sentinel file since it's at the root
    // level and never inside node_modules/.
    try {
      statSync(`${dir}/tree-sitter-bash.wasm`);
      return dir;
    } catch {
      // Not in this directory; walk up.
    }
    dir = dir.slice(0, dir.lastIndexOf("/"));
  }

  // Fallback: return the module's own directory.
  const fallback = pathname.slice(0, pathname.lastIndexOf("/"));
  return fallback || "/";
}

// ─── Public types ───────────────────────────────────────────────────────────

// ─── Public API ─────────────────────────────────────────────────────────────

/**
 * Parse Bash into an immutable, backend-neutral projection of the CST.
 *
 * The returned data never retains a web-tree-sitter node, allowing future
 * parser backends to produce the same model for the authorization walker.
 */
export function parseBashProgram(source: string): BashProgram | BashParseFailure {
  const parser = getInitializedBashParser();

  const tree = parser.parse(source);
  if (!tree) {
    throw new BashParserFailure("Bash parser did not produce a syntax tree");
  }
  const error = findSyntaxError(tree.rootNode);
  if (error) {
    return freeze({
      kind: "parse-failure",
      reason: `Bash parse error at ${error.startIndex}`,
      span: span(error),
      program: {
        kind: "program",
        source,
        statements: completeRootPrefix(tree.rootNode, source).map(projectStatement),
      },
    });
  }

  return freeze({
    kind: "program",
    source,
    statements: tree.rootNode.namedChildren.map(projectStatement),
  });
}

/**
 * Keep only error-free root statements with a concrete separator before the
 * malformed region. Some tree-sitter recoveries wrap that prefix in ERROR.
 */
function completeRootPrefix(root: SyntaxNode, source: string): SyntaxNode[] {
  const statements: SyntaxNode[] = [];
  collectCompletePrefix(root.children, source, statements);
  return statements;
}

function collectCompletePrefix(children: readonly SyntaxNode[], source: string, statements: SyntaxNode[]): void {
  for (let index = 0; index < children.length; index++) {
    const child = children[index]!;
    if (child.isError) {
      collectCompletePrefix(child.children, source, statements);
      return;
    }
    if (findSyntaxError(child)) {
      return;
    }
    if (isProjectableStatement(child)) {
      const next =
        children
          .slice(index + 1)
          .find((candidate) => candidate.type !== ";" && candidate.type !== "&" && candidate.type !== "comment") ??
        children[index + 1];
      if (!next || !hasStatementBoundary(source, child.endIndex, next.startIndex, next.type)) {
        return;
      }
      statements.push(child);
      continue;
    }
    if (child.type === ";" || child.type === "comment") {
      continue;
    }
    return;
  }
}

function hasStatementBoundary(source: string, start: number, end: number, nextType: string): boolean {
  if (nextType === ";" || nextType === "&") {
    return true;
  }
  for (let index = start; index < end; index++) {
    const character = source[index];
    if (character === ";" || character === "\n" || character === "\r") {
      return true;
    }
    if (character === "&" && source[index - 1] !== "&" && source[index + 1] !== "&") {
      return true;
    }
  }
  return false;
}

// ─── Utility helpers (pure string functions, no parser needed) ──────────────

/** Return the final path component (no trailing slash handling needed). */
export function basename(path: string): string {
  const parts = path.split("/").filter(Boolean);
  return parts[parts.length - 1] ?? "";
}

/** Match a filename against fnmatch-style globs (`*` matches anything). */
export function matchesAnyGlob(name: string, patterns: readonly string[]): boolean {
  const lower = name.toLowerCase();
  return patterns.some((pattern) => {
    const source =
      "^" +
      pattern
        .toLowerCase()
        .replace(/[.+?^${}()|[\]\\]/g, "\\$&")
        .replace(/\*/g, ".*") +
      "$";
    return new RegExp(source).test(lower);
  });
}

/** Decode literal quote concatenation and shell escapes in a static word. */
export function stripQuotes(token: string): string {
  return decodeAnsiCQuotes(token)
    .replace(/\\\r?\n/g, "")
    .replaceAll("'", "")
    .replaceAll('"', "")
    .replace(/\\([\s\S])/g, "$1");
}

/** Decode Bash's static $'...' quoting form for command-policy matching. */
function decodeAnsiCQuotes(token: string): string {
  return token.replace(/\$'((?:\\[\s\S]|[^'])*)'/g, (_match, content: string) =>
    content.replace(
      /\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|[0-7]{1,3}|[\s\S])/g,
      (_escape, value: string) => {
        if (/^x[0-9a-fA-F]+$/.test(value)) {
          return String.fromCharCode(Number.parseInt(value.slice(1), 16));
        }
        if (/^u[0-9a-fA-F]{4}$/.test(value) || /^U[0-9a-fA-F]{8}$/.test(value)) {
          return String.fromCodePoint(Number.parseInt(value.slice(1), 16));
        }
        if (/^[0-7]{1,3}$/.test(value)) {
          return String.fromCharCode(Number.parseInt(value, 8));
        }
        return (
          (
            { a: "\u0007", b: "\b", e: "\u001b", f: "\f", n: "\n", r: "\r", t: "\t", v: "\v" } as Record<string, string>
          )[value] ?? value
        );
      },
    ),
  );
}

// ─── Internal tree-sitter projection helpers ────────────────────────────────

function projectStatement(node: SyntaxNode): BashStatement {
  switch (node.type) {
    case "command":
      return projectCommand(node, []);
    case "test_command":
      return projectTestCommand(node);
    case "variable_assignment":
      return {
        kind: "command",
        assignments: [projectAssignment(node)],
        words: [],
        redirects: [],
        span: span(node),
      };
    case "redirected_statement":
      return projectRedirectedStatement(node);
    case "file_redirect":
    case "herestring_redirect":
    case "heredoc_redirect":
      return {
        kind: "command",
        assignments: [],
        words: [],
        redirects: projectRedirectNodes(node),
        span: span(node),
      };
    case "function_definition":
      return projectFunction(node);
    case "unset_command":
      return projectUnsetCommand(node);
    case "list":
      return projectList(node);
    case "pipeline":
      return {
        kind: "pipeline",
        statements: node.namedChildren.map(projectStatement),
        negated: node.children.some((child) => child.type === "!"),
        span: span(node),
      };
    case "subshell":
      return { kind: "subshell", statements: node.namedChildren.map(projectStatement), span: span(node) };
    case "compound_statement":
      return projectGroup(node);
    case "if_statement":
      return projectIf(node);
    case "time_statement":
      return projectTime(node);
    case "coproc_statement":
      return projectCoproc(node);
    default:
      return projectUnsupported(node);
  }
}

/** Flatten homogeneous left-recursive lists; mixed operators retain their control-flow tree. */
function projectList(node: SyntaxNode): BashList {
  const frames: Array<{
    readonly operator: "&&" | "||";
    readonly right: SyntaxNode;
    readonly span: SourceSpan;
  }> = [];
  let current = node;
  while (current.type === "list") {
    const operands = current.namedChildren.filter((child) => child.type !== "comment");
    const left = operands[0];
    const right = operands.at(-1);
    const operator = current.children.find((child) => child.type === "&&" || child.type === "||");
    if (!left || !right || !operator) {
      break;
    }
    frames.push({ operator: operator.type as "&&" | "||", right, span: span(current) });
    current = left;
  }
  const ordered = frames.reverse();
  if (ordered.length > 0 && ordered.every((frame) => frame.operator === ordered[0]!.operator)) {
    return {
      kind: "list",
      statements: [projectStatement(current), ...ordered.map((frame) => projectStatement(frame.right))],
      operators: ordered.map((frame) => frame.operator),
      span: span(node),
    };
  }
  let projected = projectStatement(current);
  for (const frame of ordered) {
    projected = {
      kind: "list",
      statements: [projected, projectStatement(frame.right)],
      operators: [frame.operator],
      span: frame.span,
    };
  }
  return projected as BashList;
}

function projectRedirectedStatement(node: SyntaxNode): BashStatement {
  const redirectNodes = node.namedChildren.filter(isRedirectNode);
  const descriptors = redirectDescriptors(node, redirectNodes);
  const redirects = redirectNodes.flatMap((redirect) => [
    ...projectRedirectNodes(redirect, descriptors.get(redirect)?.text),
    ...redirect.namedChildren.filter(isRedirectNode).map((child) => projectRedirect(child)),
  ]);
  const body = node.childForFieldName("body") ?? node.namedChildren.find((child) => !isRedirectNode(child));
  if (!body) {
    return {
      kind: "command",
      assignments: [],
      words: [],
      redirects,
      span: span(node),
    };
  }

  const projectedBody = projectStatement(body);
  // The grammar can wrap a whole pipeline around a redirect on its final command.
  const statement =
    body.type === "pipeline" &&
    projectedBody.kind === "pipeline" &&
    redirectNodes.some((redirect) => redirect.type === "heredoc_redirect")
      ? {
          ...projectedBody,
          statements: [
            ...projectedBody.statements.slice(0, -1),
            withRedirects(projectedBody.statements.at(-1)!, redirects, span(node), descriptorEnds(descriptors)),
          ],
          span: span(node),
        }
      : withRedirects(projectedBody, redirects, span(node), descriptorEnds(descriptors));
  const pipeline = redirectNodes.flatMap((redirect) =>
    redirect.namedChildren.filter((child) => child.type === "pipeline"),
  );
  const following = pipeline.flatMap(function flatten(part): BashStatement[] {
    return part.type === "pipeline" ? part.namedChildren.flatMap(flatten) : [projectStatement(part)];
  });
  const piped = following.length
    ? {
        kind: "pipeline" as const,
        statements: [...(statement.kind === "pipeline" ? statement.statements : [statement]), ...following],
        negated: false,
        span: span(node),
      }
    : statement;
  const expression = redirectNodes.flatMap((redirect) => redirect.childrenForFieldName("right"));
  const operator = redirectNodes.flatMap((redirect) =>
    redirect.childrenForFieldName("operator").map((child) => child.text),
  );
  return expression.length === 1 && (operator[0] === "&&" || operator[0] === "||")
    ? {
        kind: "list",
        statements: [piped, projectStatement(expression[0]!)],
        operators: [operator[0]],
        span: span(node),
      }
    : piped;
}

function projectCommand(node: SyntaxNode, redirects: readonly BashRedirect[]): BashCommand {
  const nameNode = node.childForFieldName("name");
  const commandName = nameNode?.namedChildren[0] ?? null;
  const commandRedirectNodes = node.namedChildren.filter(isRedirectNode);
  const descriptors = redirectDescriptors(node, commandRedirectNodes);
  const words = [commandName, ...node.childrenForFieldName("argument")].filter(
    (word): word is SyntaxNode => word !== null,
  );
  const command: BashCommand = {
    kind: "command",
    assignments: node.namedChildren.filter((child) => child.type === "variable_assignment").map(projectAssignment),
    words: words.map(projectWord),
    redirects: [],
    span: span(node),
  };
  return withCommandRedirects(
    command,
    [
      ...redirects,
      ...commandRedirectNodes.flatMap((redirect) => projectRedirectNodes(redirect, descriptors.get(redirect)?.text)),
    ],
    span(node),
    descriptorEnds(descriptors),
  );
}

function projectTestCommand(node: SyntaxNode): BashStatement {
  // The grammar accepts `[x]`, but Bash requires `[` and `]` to be separate words.
  if (!/^\[\s/.test(node.text) || !/\s\]$/.test(node.text)) {
    return projectUnsupported(node);
  }
  const words: BashWord[] = [{ kind: "word", text: "[", span: { start: node.startIndex, end: node.startIndex + 1 } }];
  let unsupported = false;
  const collect = (expression: SyntaxNode): void => {
    if (
      ["unary_expression", "binary_expression", "ternary_expression", "parenthesized_expression"].includes(
        expression.type,
      )
    ) {
      for (const child of expression.children) {
        collect(child);
      }
    } else if (!expression.isNamed && !["!", "=", "==", "!="].includes(expression.text)) {
      unsupported = true;
    } else if (expression.type === "test_operator" || !expression.isNamed) {
      words.push({ kind: "word", text: expression.text, span: span(expression) });
    } else if (expression.type === "extglob_pattern" && /^[A-Za-z0-9_./-]+$/.test(expression.text)) {
      words.push({ kind: "word", text: expression.text, span: span(expression) });
    } else {
      words.push(projectWord(expression));
    }
  };
  for (const expression of node.namedChildren) {
    collect(expression);
  }
  if (unsupported) {
    return projectUnsupported(node);
  }
  words.push({ kind: "word", text: "]", span: { start: node.endIndex - 1, end: node.endIndex } });
  return { kind: "command", assignments: [], words, redirects: [], span: span(node) };
}

/** The grammar can attach descriptor 0 to a command word or a preceding redirect's extra destination. */
function redirectDescriptors(node: SyntaxNode, redirects: readonly SyntaxNode[]): Map<SyntaxNode, SyntaxNode> {
  const descriptors = new Map<SyntaxNode, SyntaxNode>();
  for (const redirect of redirects) {
    const previous = node.namedChildren.find((child) => child.endIndex === redirect.startIndex);
    const word =
      previous?.type === "command"
        ? previous.namedChildren.find((child) => child.endIndex === redirect.startIndex)
        : previous;
    const candidate =
      word?.type === "command_name"
        ? word.namedChildren[0]
        : word?.type === "file_redirect"
          ? word.childrenForFieldName("destination").length > 1
            ? word.childrenForFieldName("destination").at(-1)
            : undefined
          : word;
    if (candidate?.type === "number" && candidate.endIndex === redirect.startIndex) {
      descriptors.set(redirect, candidate);
    }
  }
  return descriptors;
}

function descriptorEnds(descriptors: ReadonlyMap<SyntaxNode, SyntaxNode>): ReadonlySet<number> {
  return new Set([...descriptors.values()].map((descriptor) => descriptor.endIndex));
}

function projectAssignment(node: SyntaxNode): BashAssignment {
  const name = node.childForFieldName("name");
  const value = node.childForFieldName("value");
  return {
    name: name?.text ?? "",
    value: value ? projectWord(value) : null,
    span: span(node),
  };
}

function projectRedirectNodes(node: SyntaxNode, explicitDescriptor?: string): BashRedirect[] {
  const starts = node.namedChildren.filter((child) => child.type === "heredoc_start");
  return starts.length > 1
    ? starts.map((_, index) => projectRedirect(node, index === 0 ? explicitDescriptor : undefined, index))
    : [projectRedirect(node, explicitDescriptor)];
}

function projectRedirect(node: SyntaxNode, explicitDescriptor?: string, documentIndex = 0): BashRedirect {
  const starts = node.namedChildren.filter((child) => child.type === "heredoc_start");
  const ends = node.namedChildren.filter((child) => child.type === "heredoc_end");
  const bodies = node.namedChildren.filter((child) => child.type === "heredoc_body");
  const start = starts[documentIndex];
  const end = ends[documentIndex];
  const body = bodies[documentIndex];
  const header =
    documentIndex > 0 && start
      ? node.text.slice(starts[documentIndex - 1]!.endIndex - node.startIndex, start.startIndex - node.startIndex)
      : "";
  const operator =
    documentIndex > 0
      ? (/<<-?/.exec(header)?.[0] ?? "")
      : (node.children.find((child) => !child.isNamed && /^(?:[<>]|&>)/.test(child.text))?.text ?? "");
  const descriptorText =
    documentIndex > 0
      ? /(\d+)<<-?\s*$/.exec(header)?.[1]
      : (node.childForFieldName("descriptor")?.text ?? explicitDescriptor);
  const descriptor =
    descriptorText === undefined
      ? operator.startsWith("<")
        ? 0
        : 1
      : /^\d+$/.test(descriptorText) && Number.isSafeInteger(Number(descriptorText))
        ? Number(descriptorText)
        : null;
  const words =
    node.type === "herestring_redirect"
      ? node.namedChildren.filter((child) => child.type !== "file_descriptor").map(projectWord)
      : node.childrenForFieldName("destination").map(projectWord);
  const content = node.type === "herestring_redirect" ? (words[0] ?? null) : null;
  const previous = documentIndex > 0 ? ends[documentIndex - 1] : starts.at(-1);
  const newline = previous ? node.text.indexOf("\n", previous.endIndex - node.startIndex) : -1;
  const bodyStart = newline < 0 ? -1 : node.startIndex + newline + 1;
  const documentContent =
    node.type === "heredoc_redirect" && start && end && bodyStart > start.endIndex
      ? {
          kind: "expansion" as const,
          text: node.text.slice(bodyStart - node.startIndex, end.startIndex - node.startIndex),
          statements: /['"\\]/.test(start.text) ? [] : body ? projectNestedStatements(body) : [],
          span: { start: bodyStart, end: end.startIndex },
        }
      : null;
  const kind =
    node.type === "herestring_redirect"
      ? "here-string"
      : node.type === "heredoc_redirect"
        ? "here-document"
        : operator === "<&" || operator === ">&"
          ? words[0]?.text === "-"
            ? "close"
            : "duplicate"
          : operator === "<"
            ? "input"
            : operator === "<>"
              ? "read-write"
              : operator === ">>" || operator === "&>>"
                ? "append"
                : [">", ">|", "&>"].includes(operator)
                  ? "output"
                  : "unsupported";
  let root = node;
  if (node.type === "heredoc_redirect") {
    while (root.parent) {
      root = root.parent;
    }
  }
  const unmodeledDocumentSyntax =
    node.type === "heredoc_redirect" &&
    (starts.length !== ends.length ||
      starts.length !== bodies.length ||
      starts.some((delimiter, index) => !ends[index]?.text || ends[index]?.text !== stripQuotes(delimiter.text)) ||
      ends.some((delimiter) => ![undefined, "\n"].includes(root.text[delimiter.endIndex])) ||
      (!/['"\\]/.test(start?.text ?? "") && /\\\n\t*$/.test(documentContent?.text ?? "")) ||
      node.namedChildren.some(
        (child) =>
          !["file_descriptor", "heredoc_start", "heredoc_body", "heredoc_end", "file_redirect", "pipeline"].includes(
            child.type,
          ) &&
          !(child.type === "word" && child.text.startsWith("\n") && projectNestedStatements(child).length === 0) &&
          !(
            child.startIndex === node.childForFieldName("right")?.startIndex &&
            child.endIndex === node.childForFieldName("right")?.endIndex &&
            ["&&", "||"].includes(node.childForFieldName("operator")?.text ?? "")
          ),
      ));
  return {
    kind: unmodeledDocumentSyntax ? "unsupported" : kind,
    operator,
    descriptor,
    descriptorExplicit: descriptorText !== undefined,
    target: kind === "here-string" || kind === "here-document" ? null : (words[0] ?? null),
    ...(kind === "here-string"
      ? { content }
      : node.type === "heredoc_redirect"
        ? { content: documentContent, quotedDelimiter: /['"\\]/.test(start?.text ?? "") }
        : {}),
    words: node.type === "heredoc_redirect" ? (documentContent ? [documentContent] : []) : words,
    span:
      documentIndex > 0 && start && end ? { start: start.startIndex - header.length, end: end.endIndex } : span(node),
  };
}

function projectFunction(node: SyntaxNode): BashStatement {
  const name = node.childForFieldName("name") ?? node.namedChildren.find((child) => child.type === "word");
  if (name?.text.includes("\\")) {
    return projectUnsupported(node);
  }
  const bodyNode =
    node.childForFieldName("body") ?? node.namedChildren.find((child) => child !== name && !isRedirectNode(child));
  const body = bodyNode
    ? projectStatement(bodyNode)
    : { kind: "unsupported" as const, reason: "Function body is missing", statements: [], span: span(node) };
  return {
    kind: "function",
    name: name?.text ?? "",
    body,
    redirects: node.namedChildren.filter(isRedirectNode).flatMap((redirect) => projectRedirectNodes(redirect)),
    span: span(node),
  };
}

function projectUnsetCommand(node: SyntaxNode): BashCommand {
  const executable = node.text.startsWith("unsetenv") ? "unsetenv" : "unset";
  return {
    kind: "command",
    assignments: [],
    words: [
      { kind: "word", text: executable, span: { start: node.startIndex, end: node.startIndex + executable.length } },
      ...node.namedChildren.map(projectWord),
    ],
    redirects: [],
    span: span(node),
  };
}

function projectGroup(node: SyntaxNode): BashGroup {
  return { kind: "group", statements: node.namedChildren.map(projectStatement), span: span(node) };
}

function projectIf(node: SyntaxNode): BashIf {
  const thenNode = node.children.find((child) => child.type === "then");
  const elseNode = node.namedChildren.find((child) => child.type === "else_clause");
  const condition = node.namedChildren
    .filter((child) => child.type !== "else_clause" && (!thenNode || child.endIndex <= thenNode.startIndex))
    .map(projectStatement);
  const consequent = node.namedChildren
    .filter((child) => child.type !== "else_clause" && (!thenNode || child.startIndex >= thenNode.endIndex))
    .map(projectStatement);
  const alternate = elseNode ? elseNode.namedChildren.map(projectStatement) : [];
  return { kind: "if", condition, consequent, alternate, span: span(node) };
}

function projectTime(node: SyntaxNode): BashTime {
  const bodyNode = node.childForFieldName("body");
  return {
    kind: "time",
    body: bodyNode ? projectStatement(bodyNode) : null,
    posix: node.childForFieldName("posix") !== null,
    span: span(node),
  };
}

function projectCoproc(node: SyntaxNode): BashCoproc {
  const body = node.childForFieldName("body");
  return {
    kind: "coproc",
    name: node.childForFieldName("name")?.text ?? null,
    body: body
      ? projectStatement(body)
      : { kind: "unsupported", reason: "Coprocess body is missing", statements: [], span: span(node) },
    span: span(node),
  };
}

function projectWord(node: SyntaxNode): BashWord {
  const shared = { text: node.text, span: span(node) };
  switch (node.type) {
    case "word":
    case "variable_name":
    case "raw_string":
    case "ansi_c_string":
    case "number":
    case "string_content":
      return { kind: "word", ...shared };
    case "string":
      return node.namedChildren.length === 0
        ? { kind: "word", ...shared }
        : { kind: "concatenation", ...shared, parts: node.namedChildren.map(projectWord) };
    case "simple_expansion":
    case "expansion":
      return { kind: "expansion", ...shared, statements: projectNestedStatements(node) };
    case "command_substitution":
      return { kind: "command-substitution", ...shared, statements: node.namedChildren.map(projectStatement) };
    case "process_substitution":
      return { kind: "expansion", ...shared, statements: projectNestedStatements(node) };
    case "concatenation":
      return { kind: "concatenation", ...shared, parts: node.namedChildren.map(projectWord) };
    default:
      return {
        kind: "unsupported-word",
        ...shared,
        reason: `Unsupported Bash word syntax: ${node.type}`,
        statements: projectNestedStatements(node),
      };
  }
}

function projectUnsupported(node: SyntaxNode): BashStatement {
  return {
    kind: "unsupported",
    reason: `Unsupported Bash syntax: ${node.type}`,
    statements: projectNestedStatements(node),
    span: span(node),
  };
}

function projectNestedStatements(node: SyntaxNode): BashStatement[] {
  const statements: BashStatement[] = [];
  for (const child of node.namedChildren) {
    if (isProjectableStatement(child)) {
      statements.push(projectStatement(child));
    } else {
      statements.push(...projectNestedStatements(child));
    }
  }
  return statements;
}

function isProjectableStatement(node: SyntaxNode): boolean {
  return [
    "command",
    "test_command",
    "redirected_statement",
    "function_definition",
    "list",
    "pipeline",
    "subshell",
    "compound_statement",
    "if_statement",
    "time_statement",
    "coproc_statement",
  ].includes(node.type);
}

function withRedirects(
  statement: BashStatement,
  redirects: readonly BashRedirect[],
  statementSpan: SourceSpan,
  excludedWords?: ReadonlySet<number>,
): BashStatement {
  switch (statement.kind) {
    case "command":
      return withCommandRedirects(statement, redirects, statementSpan, excludedWords);
    case "function":
    case "list":
    case "pipeline":
    case "subshell":
    case "group":
    case "if":
    case "time":
    case "coproc":
    case "unsupported":
      return { ...statement, redirects: [...(statement.redirects ?? []), ...redirects], span: statementSpan };
  }
}

/** The grammar groups trailing command arguments into file_redirect destinations. */
function withCommandRedirects(
  command: BashCommand,
  redirects: readonly BashRedirect[],
  statementSpan: SourceSpan,
  excludedWords?: ReadonlySet<number>,
): BashCommand {
  const trailing = redirects.flatMap((redirect) =>
    ["here-string", "here-document"].includes(redirect.kind) ? [] : redirect.words.slice(1),
  );
  return {
    ...command,
    words: [...command.words, ...trailing]
      .filter((word) => !excludedWords?.has(word.span.end))
      .sort((left, right) => left.span.start - right.span.start),
    redirects: [
      ...command.redirects,
      ...redirects.map((redirect) =>
        ["here-string", "here-document"].includes(redirect.kind)
          ? redirect
          : { ...redirect, words: redirect.words.slice(0, 1) },
      ),
    ],
    span: statementSpan,
  };
}

function findSyntaxError(node: SyntaxNode): SyntaxNode | null {
  if (node.isError || node.isMissing) {
    return node;
  }
  for (const child of node.children) {
    const error = findSyntaxError(child);
    if (error) {
      return error;
    }
  }
  return null;
}

function span(node: SyntaxNode): SourceSpan {
  return { start: node.startIndex, end: node.endIndex };
}

function freeze<T>(value: T): T {
  if (value && typeof value === "object" && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) {
      freeze(child);
    }
    Object.freeze(value);
  }
  return value;
}

function isRedirectNode(node: SyntaxNode): boolean {
  return ["file_redirect", "herestring_redirect", "heredoc_redirect"].includes(node.type);
}
