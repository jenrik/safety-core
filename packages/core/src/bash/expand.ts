import { stripQuotes } from "../shell.js";
import type { BashCommand, BashRedirect, BashRedirectKind, BashWord, SourceSpan } from "./cst.js";
import {
  assignBinding,
  beginCommandOverlay,
  type Environment,
  type EnvironmentPatch,
  hasBinding,
  known,
  lookupBinding,
  setExported,
  unknown,
} from "./environment.js";
import type { BashIoContext } from "./io.js";
import { isBindingResolvedWord, markBindingResolvedWord } from "./word-provenance.js";

export { isBindingResolvedWord } from "./word-provenance.js";

export interface ResolvedKnownWord {
  readonly kind: "known";
  readonly value: string;
}

export interface ExpansionUnknownReason {
  readonly kind:
    | "unknown-variable"
    | "command-substitution"
    | "process-substitution"
    | "indirect-expansion"
    | "array-expansion"
    | "arithmetic-expansion"
    | "unsupported-parameter-expansion"
    | "unsupported-dollar-expansion"
    | "globbing"
    | "tilde-expansion"
    | "brace-expansion"
    | "unquoted-expansion"
    | "carriage-return-continuation"
    | "unsupported-word";
  readonly span: SourceSpan;
  readonly variable?: string;
  /** Non-serialized source pieces of an unresolved word; binding values are referenced by name. */
  readonly sourceFragments?: readonly (
    | { readonly kind: "literal"; readonly value: string }
    | { readonly kind: "binding"; readonly variable: string }
    | { readonly kind: "unknown" }
  )[];
}

export interface ResolvedUnknownWord {
  readonly kind: "unknown";
  readonly reason: ExpansionUnknownReason;
}

export type ResolvedWord = ResolvedKnownWord | ResolvedUnknownWord;

export type SymbolicWordFragment = { readonly kind: "literal"; readonly value: string } | { readonly kind: "unknown" };

export interface SymbolicWordShape {
  readonly fragments: readonly SymbolicWordFragment[];
  readonly fields: "one" | "one-or-more" | "zero-or-more";
}

const symbolicWordShapes = new WeakMap<ResolvedUnknownWord, SymbolicWordShape>();

/** Internal expansion shape. The WeakMap keeps literal fragments out of serialization. */
export function symbolicWordShape(word: ResolvedWord): SymbolicWordShape | undefined {
  return word.kind === "unknown" ? symbolicWordShapes.get(word) : undefined;
}

export interface NormalizedRedirect {
  readonly kind: BashRedirectKind;
  readonly target: ResolvedWord | null;
  readonly operator?: string;
  readonly descriptor?: number | null;
  readonly content?: ResolvedWord | null;
  readonly span?: SourceSpan;
}

/** A simple command with a fully static-or-redacted view of each word. */
export interface NormalizedCommand {
  readonly executable: ResolvedWord | null;
  readonly argv: readonly ResolvedWord[];
  readonly redirects: readonly NormalizedRedirect[];
  /** Effective environment for an external invocation, including prefix assignments. */
  readonly environment: Environment;
  /**
   * Assignment writes in source order. For external commands this is a
   * command-local overlay; for assignment-only commands it is persistent.
   */
  readonly assignmentPatch: EnvironmentPatch;
  /** Effective inherited descriptor bindings, supplied by the walker. */
  readonly io?: BashIoContext;
  readonly inheritedRedirects?: readonly NormalizedRedirect[];
  readonly cwd?: string | null;
}

/** Build an argv-preserving child invocation without passing through shell syntax. */
export function normalizedInvocation(words: readonly ResolvedWord[], environment: Environment): NormalizedCommand {
  const [executable = null, ...argv] = words;
  return freeze({
    executable,
    argv: freeze(argv),
    redirects: freeze([]),
    environment,
    assignmentPatch: freeze({
      environment,
      writes: readonlySet([]),
    }),
  });
}

/**
 * Resolve only literal text and direct variable references from an explicit
 * environment snapshot. This is deliberately not a shell evaluator.
 */
export function expandWord(word: BashWord, environment: Environment): ResolvedWord {
  return expandWordInContext(word, environment, "argument");
}

type WordContext = "assignment" | "executable" | "argument" | "redirect" | "here-string" | "here-document";

function expandWordInContext(word: BashWord, environment: Environment, context: WordContext): ResolvedWord {
  switch (word.kind) {
    case "command-substitution":
      return symbolicUnknown("command-substitution", word.span, context === "assignment" ? "one" : "zero-or-more");
    case "unsupported-word":
      return symbolicUnknown("unsupported-word", word.span, context === "assignment" ? "one" : "zero-or-more");
    case "word":
    case "expansion":
      return expandStaticText(word.text, word.span, environment, context);
    case "concatenation": {
      const unsupported = unsupportedPart(word);
      return unsupported ?? expandStaticText(word.text, word.span, environment, context);
    }
  }
}

/**
 * Apply assignments left-to-right before resolving a command. Prefix writes
 * receive an overlay, while same-command words expand against the caller.
 */
export function normalizeCommand(
  command: BashCommand,
  environment: Environment,
  sourceDerivedFromBinding = false,
): NormalizedCommand {
  const hasInvocation = command.words.length > 0;
  let assignmentEnvironment =
    hasInvocation && command.assignments.length > 0 ? beginCommandOverlay(environment) : environment;
  const writes: string[] = [];

  for (const assignment of command.assignments) {
    const resolved = assignment.value
      ? expandWordInContext(assignment.value, assignmentEnvironment, "assignment")
      : resolvedKnown("");
    assignmentEnvironment = assignBinding(assignmentEnvironment, assignment.name, bindingValue(resolved));
    if (hasInvocation) {
      assignmentEnvironment = setExported(assignmentEnvironment, assignment.name, true);
    }
    writes.push(assignment.name);
  }

  const effectiveEnvironment = hasInvocation ? assignmentEnvironment : environment;
  const [executableWord, ...argumentWords] = command.words;
  const executable = executableWord
    ? retainBindingProvenance(expandWordInContext(executableWord, environment, "executable"), sourceDerivedFromBinding)
    : null;
  const argv = argumentWords.map((word) =>
    retainBindingProvenance(expandWordInContext(word, environment, "argument"), sourceDerivedFromBinding),
  );
  const redirects = command.redirects.map((redirect) =>
    normalizeRedirect(redirect, environment, sourceDerivedFromBinding),
  );
  const patchEnvironment = assignmentEnvironment;

  return freeze({
    executable,
    argv: freeze(argv),
    redirects: freeze(redirects),
    environment: effectiveEnvironment,
    assignmentPatch: freeze({
      environment: patchEnvironment,
      writes: readonlySet(writes),
    }),
  });
}

export function normalizeRedirect(
  redirect: BashRedirect,
  environment: Environment,
  sourceDerivedFromBinding = false,
): NormalizedRedirect {
  const content = redirect.content
    ? retainBindingProvenance(
        redirect.kind === "here-document"
          ? redirect.quotedDelimiter
            ? resolvedKnown(
                redirect.operator === "<<-" ? redirect.content.text.replace(/^\t+/gm, "") : redirect.content.text,
              )
            : expandStaticText(
                redirect.operator === "<<-" ? redirect.content.text.replace(/^\t+/gm, "") : redirect.content.text,
                redirect.content.span,
                environment,
                "here-document",
              )
          : expandWordInContext(redirect.content, environment, "here-string"),
        sourceDerivedFromBinding,
      )
    : null;
  const target = redirect.target
    ? retainBindingProvenance(expandWordInContext(redirect.target, environment, "redirect"), sourceDerivedFromBinding)
    : null;
  const implicitFile =
    redirect.kind === "duplicate" &&
    redirect.operator === ">&" &&
    redirect.descriptorExplicit === false &&
    target?.kind === "known" &&
    target.value !== "-" &&
    !/^\d+-?$/.test(target.value);
  return freeze({
    kind: implicitFile
      ? "output"
      : redirect.kind === "duplicate" && target?.kind === "known" && target.value === "-"
        ? "close"
        : redirect.kind,
    target,
    ...(redirect.operator === undefined ? {} : { operator: implicitFile ? "&>" : redirect.operator }),
    ...(redirect.descriptor === undefined ? {} : { descriptor: redirect.descriptor }),
    ...(redirect.kind === "here-string"
      ? {
          content:
            content?.kind === "known" ? resolvedKnown(`${content.value}\n`, isBindingResolvedWord(content)) : content,
        }
      : redirect.kind === "here-document"
        ? { content }
        : {}),
    span: redirect.span,
  });
}

function expandStaticText(
  text: string,
  span: SourceSpan,
  environment: Environment,
  context: WordContext,
): ResolvedWord {
  let value = "";
  let containsBindingValue = false;
  let quote: "single" | "double" | null = null;
  let firstUnknown: ResolvedUnknownWord | undefined;
  let unknownMaySplit = false;
  const fragments: SymbolicWordFragment[] = [];
  const sourceFragments: NonNullable<ExpansionUnknownReason["sourceFragments"]>[number][] = [];
  let sourceLiteral = "";
  const flushSourceLiteral = (): void => {
    if (sourceLiteral) {
      sourceFragments.push(freeze({ kind: "literal", value: sourceLiteral }));
      sourceLiteral = "";
    }
  };
  const appendLiteral = (literal: string): void => {
    value += literal;
    sourceLiteral += literal;
  };
  const withCurrentSourceFragments = (word: ResolvedUnknownWord): ResolvedUnknownWord => {
    const current = sourceLiteral
      ? [...sourceFragments, freeze({ kind: "literal" as const, value: sourceLiteral })]
      : sourceFragments;
    return current.length > 0 ? withSourceFragments(word, current) : word;
  };
  const appendUnknown = (
    word: ResolvedUnknownWord,
    sourceFragment: NonNullable<ExpansionUnknownReason["sourceFragments"]>[number] = UNKNOWN_FRAGMENT,
  ): void => {
    if (value.length > 0) {
      fragments.push(freeze({ kind: "literal", value }));
      value = "";
    }
    flushSourceLiteral();
    if (sourceFragment.kind !== "unknown" || sourceFragments.at(-1)?.kind !== "unknown") {
      sourceFragments.push(sourceFragment);
    }
    if (fragments.at(-1)?.kind !== "unknown") {
      fragments.push(UNKNOWN_FRAGMENT);
    }
    firstUnknown ??= word;
    unknownMaySplit ||= quote === null && !["assignment", "here-string", "here-document"].includes(context);
  };

  for (let index = 0; index < text.length; ) {
    const character = text[index]!;

    if (character === "\\" && quote === "single") {
      appendLiteral(character);
      index++;
      continue;
    }
    if (character === "\\") {
      const escaped = text[index + 1];
      if (escaped === "\n") {
        index += 2;
        continue;
      }
      if (escaped === "\r" && text[index + 2] === "\n") {
        appendUnknown(unresolved("carriage-return-continuation", span));
        index += 3;
        continue;
      }
      if (
        escaped &&
        (context === "here-document"
          ? escaped === "$" || escaped === "`" || escaped === "\\"
          : quote !== "double" || escaped === "$" || escaped === "\\" || escaped === '"')
      ) {
        appendLiteral(escaped);
        index += 2;
      } else {
        appendLiteral(character);
        index++;
      }
      continue;
    }
    if (context !== "here-document" && character === "'" && quote !== "double") {
      quote = quote === "single" ? null : "single";
      index++;
      continue;
    }
    if (context !== "here-document" && character === '"' && quote !== "single") {
      quote = quote === "double" ? null : "double";
      index++;
      continue;
    }
    if (quote !== "single" && (character === "<" || character === ">") && text[index + 1] === "(") {
      appendUnknown(unresolved("process-substitution", span));
      index = expansionEnd(text, index + 1);
      continue;
    }
    if (quote !== "single" && character === "`") {
      appendUnknown(unresolved("command-substitution", span));
      index = backtickEnd(text, index + 1);
      continue;
    }
    if (
      quote === null &&
      !["here-string", "here-document"].includes(context) &&
      (character === "*" || character === "?" || (character === "[" && text.indexOf("]", index + 1) !== -1))
    ) {
      appendUnknown(unresolved("globbing", span));
      index++;
      continue;
    }
    if (context !== "here-document" && quote === null && character === "$" && text[index + 1] === "'") {
      const end = ansiCQuoteEnd(text, index + 2);
      if (end < 0) {
        return withCurrentSourceFragments(unresolved("unsupported-dollar-expansion", span));
      }
      if (context === "here-string") {
        const decoded = decodeInlineAnsiQuote(text.slice(index + 2, end));
        if (decoded === undefined) {
          return withCurrentSourceFragments(unresolved("unsupported-dollar-expansion", span));
        }
        appendLiteral(decoded);
      } else {
        appendLiteral(stripQuotes(text.slice(index, end + 1)));
      }
      index = end + 1;
      continue;
    }
    if (
      context === "here-document" &&
      character === "$" &&
      (text[index + 1] === "'" || /\s/.test(text[index + 1] ?? ""))
    ) {
      appendLiteral(character);
      index++;
      continue;
    }
    if (quote !== "single" && character === "$") {
      const expansion = expandVariableAt(
        text,
        index,
        span,
        environment,
        context,
        quote === "double" || context === "here-document",
      );
      if (expansion.kind === "unknown") {
        const variable = expansion.variable ?? expansion.value.reason.variable;
        appendUnknown(
          expansion.value,
          variable === undefined ? UNKNOWN_FRAGMENT : freeze({ kind: "binding", variable }),
        );
      } else {
        value += expansion.value.value;
        const fromBinding = isBindingResolvedWord(expansion.value);
        containsBindingValue ||= fromBinding;
        if (expansion.variable !== undefined) {
          flushSourceLiteral();
          sourceFragments.push(freeze({ kind: "binding", variable: expansion.variable }));
        } else if (!fromBinding) {
          sourceLiteral += expansion.value.value;
        }
      }
      index = expansion.next;
      continue;
    }
    if (quote === null && context !== "here-document" && character === "~") {
      appendUnknown(unresolved("tilde-expansion", span));
      index++;
      continue;
    }
    if (
      quote === null &&
      !["here-string", "here-document"].includes(context) &&
      character === "{" &&
      text[index + 1] !== "}"
    ) {
      appendUnknown(unresolved("brace-expansion", span));
      index++;
      continue;
    }

    appendLiteral(character);
    index++;
  }

  if (!firstUnknown) {
    return resolvedKnown(value, containsBindingValue);
  }
  if (value.length > 0) {
    fragments.push(freeze({ kind: "literal", value }));
  }
  flushSourceLiteral();
  const hasLiteral = fragments.some((fragment) => fragment.kind === "literal" && fragment.value.length > 0);
  const unresolvedWord = sourceFragments.length > 0 ? withSourceFragments(firstUnknown, sourceFragments) : firstUnknown;
  return withSymbolicShape(
    unresolvedWord,
    freeze({
      fragments: freeze(fragments),
      fields: unknownMaySplit ? (hasLiteral ? "one-or-more" : "zero-or-more") : "one",
    }),
  );
}

/** A deliberately finite ANSI-C subset; unsupported escapes remain unknown. */
function decodeInlineAnsiQuote(content: string): string | undefined {
  let result = "";
  const escapes: Record<string, string> = {
    a: "\u0007",
    b: "\b",
    e: "\u001b",
    E: "\u001b",
    f: "\f",
    n: "\n",
    r: "\r",
    t: "\t",
    v: "\v",
    "\\": "\\",
    "'": "'",
    '"': '"',
    "?": "?",
  };
  for (let index = 0; index < content.length; index++) {
    if (content[index] !== "\\") {
      result += content[index];
      continue;
    }
    const next = content[++index];
    if (next === undefined) {
      return undefined;
    }
    if (Object.hasOwn(escapes, next)) {
      result += escapes[next];
      continue;
    }
    const numeric = /^[0-7]{1,3}/.exec(content.slice(index));
    const hex = next === "x" ? /^[0-9a-fA-F]{1,2}/.exec(content.slice(index + 1)) : null;
    if (numeric || hex) {
      const code = Number.parseInt((numeric ?? hex)![0], numeric ? 8 : 16) & 0xff;
      if (code === 0) {
        return result;
      }
      // Non-UTF-8 shell bytes cannot be represented by a JS string proof.
      if (code > 127) {
        return undefined;
      }
      result += String.fromCharCode(code);
      index += numeric ? numeric[0].length - 1 : hex![0].length;
      continue;
    }
    return undefined;
  }
  return result;
}

type VariableExpansion =
  | { readonly kind: "known"; readonly value: ResolvedKnownWord; readonly next: number; readonly variable?: string }
  | {
      readonly kind: "unknown";
      readonly value: ResolvedUnknownWord;
      readonly next: number;
      readonly variable?: string;
    };

function expandVariableAt(
  text: string,
  start: number,
  span: SourceSpan,
  environment: Environment,
  context: WordContext,
  quoted: boolean,
): VariableExpansion {
  const next = text[start + 1];
  if (next === "(") {
    return {
      kind: "unknown",
      value: unresolved(text[start + 2] === "(" ? "arithmetic-expansion" : "command-substitution", span),
      next: expansionEnd(text, start + 1),
    };
  }
  if (next === "{") {
    const close = text.indexOf("}", start + 2);
    if (close < 0) {
      return { kind: "unknown", value: unresolved("unsupported-parameter-expansion", span), next: text.length };
    }
    const content = text.slice(start + 2, close);
    if (content.startsWith("!")) {
      return {
        kind: "unknown",
        value: unresolved("indirect-expansion", span, variablePrefix(content.slice(1))),
        next: close + 1,
      };
    }
    if (content.includes("[")) {
      return { kind: "unknown", value: unresolved("array-expansion", span, variablePrefix(content)), next: close + 1 };
    }
    if (!isVariableReference(content)) {
      return {
        kind: "unknown",
        value: unresolved("unsupported-parameter-expansion", span, variablePrefix(content)),
        next: close + 1,
      };
    }
    return resolveVariable(content, span, environment, close + 1, context, quoted);
  }
  if (next && /[0-9]/.test(next)) {
    return resolveVariable(next, span, environment, start + 2, context, quoted);
  }
  if (!next || !isVariableStart(next)) {
    return {
      kind: "unknown",
      value: unresolved("unsupported-dollar-expansion", span),
      next: Math.min(start + 2, text.length),
    };
  }

  let end = start + 2;
  while (end < text.length && isVariablePart(text[end]!)) {
    end++;
  }
  return resolveVariable(text.slice(start + 1, end), span, environment, end, context, quoted);
}

function resolveVariable(
  variable: string,
  span: SourceSpan,
  environment: Environment,
  next: number,
  context: WordContext,
  quoted: boolean,
): VariableExpansion {
  const binding = lookupBinding(environment, variable).value;
  if (binding.kind === "unset") {
    if (environment.missingBindings === "unset" || hasBinding(environment, variable)) {
      return { kind: "known", value: resolvedKnown(""), next, variable };
    }
    return { kind: "unknown", value: unresolved("unknown-variable", span, variable), next, variable };
  }
  if (binding.kind !== "known") {
    return { kind: "unknown", value: unresolved("unknown-variable", span, variable), next, variable };
  }
  if (
    !quoted &&
    context !== "assignment" &&
    context !== "here-string" &&
    context !== "here-document" &&
    changesUnquotedWordShape(binding.value, environment)
  ) {
    return {
      kind: "unknown",
      value: unresolved("unquoted-expansion", span, variable),
      next,
      variable,
    };
  }
  return { kind: "known", value: resolvedKnown(binding.value, true), next, variable };
}

function ansiCQuoteEnd(text: string, start: number): number {
  let escaped = false;
  for (let index = start; index < text.length; index++) {
    const character = text[index]!;
    if (escaped) {
      escaped = false;
      continue;
    }
    if (character === "\\") {
      escaped = true;
      continue;
    }
    if (character === "'") {
      return index;
    }
  }
  return -1;
}

function unsupportedPart(word: BashWord): ResolvedUnknownWord | undefined {
  switch (word.kind) {
    case "command-substitution":
      return undefined;
    case "unsupported-word":
      return unresolved("unsupported-word", word.span);
    case "concatenation":
      for (const part of word.parts) {
        const unsupported = unsupportedPart(part);
        if (unsupported) {
          return unsupported;
        }
      }
      return undefined;
    case "word":
    case "expansion":
      return undefined;
  }
}

function expansionEnd(text: string, opening: number): number {
  let depth = 0;
  let quote: "single" | "double" | null = null;
  let escaped = false;
  for (let index = opening; index < text.length; index++) {
    const character = text[index]!;
    if (escaped) {
      escaped = false;
      continue;
    }
    if (character === "\\" && quote !== "single") {
      escaped = true;
      continue;
    }
    if (character === "'" && quote !== "double") {
      quote = quote === "single" ? null : "single";
      continue;
    }
    if (character === '"' && quote !== "single") {
      quote = quote === "double" ? null : "double";
      continue;
    }
    if (quote) {
      continue;
    }
    if (character === "(") {
      depth++;
    }
    if (character === ")" && --depth === 0) {
      return index + 1;
    }
  }
  return text.length;
}

function backtickEnd(text: string, start: number): number {
  let escaped = false;
  for (let index = start; index < text.length; index++) {
    const character = text[index]!;
    if (escaped) {
      escaped = false;
      continue;
    }
    if (character === "\\") {
      escaped = true;
      continue;
    }
    if (character === "`") {
      return index + 1;
    }
  }
  return text.length;
}

function changesUnquotedWordShape(value: string, environment: Environment): boolean {
  const ifs = lookupBinding(environment, "IFS").value;
  if (ifs.kind === "unknown") {
    return true;
  }
  const delimiters = ifs.kind === "known" ? ifs.value : " \t\n";
  return value.length === 0 || [...delimiters].some((delimiter) => value.includes(delimiter)) || /[*?[]/.test(value);
}

function bindingValue(word: ResolvedWord) {
  return word.kind === "known" ? known(word.value) : unknown({ kind: word.reason.kind, span: word.reason.span });
}

function unresolved(kind: ExpansionUnknownReason["kind"], span: SourceSpan, variable?: string): ResolvedUnknownWord {
  return freeze({
    kind: "unknown",
    reason: freeze({
      kind,
      span: freeze({ start: span.start, end: span.end }),
      ...(variable ? { variable } : {}),
    }),
  });
}

function withSourceFragments(
  word: ResolvedUnknownWord,
  sourceFragments: readonly NonNullable<ExpansionUnknownReason["sourceFragments"]>[number][],
): ResolvedUnknownWord {
  const reason: ExpansionUnknownReason = { ...word.reason };
  // Keep the hint available to policies without leaking it into ordinary JSON traces.
  Object.defineProperty(reason, "sourceFragments", {
    value: freeze([...sourceFragments]),
    enumerable: false,
  });
  return freeze({
    kind: "unknown",
    reason: freeze(reason),
  });
}

function symbolicUnknown(
  kind: ExpansionUnknownReason["kind"],
  span: SourceSpan,
  fields: SymbolicWordShape["fields"],
): ResolvedUnknownWord {
  return withSymbolicShape(unresolved(kind, span), freeze({ fragments: freeze([UNKNOWN_FRAGMENT]), fields }));
}

function withSymbolicShape(word: ResolvedUnknownWord, shape: SymbolicWordShape): ResolvedUnknownWord {
  symbolicWordShapes.set(word, shape);
  return word;
}

const UNKNOWN_FRAGMENT: SymbolicWordFragment = freeze({ kind: "unknown" });

function resolvedKnown(value: string, fromBinding = false): ResolvedKnownWord {
  const result = freeze({ kind: "known" as const, value });
  if (fromBinding) {
    markBindingResolvedWord(result);
  }
  return result;
}

function retainBindingProvenance(word: ResolvedWord, sourceDerivedFromBinding: boolean): ResolvedWord {
  return sourceDerivedFromBinding && word.kind === "known" && !isBindingResolvedWord(word)
    ? resolvedKnown(word.value, true)
    : word;
}

function isVariableReference(value: string): boolean {
  if (/^[0-9]+$/.test(value)) {
    return true;
  }
  return value.length > 0 && isVariableStart(value[0]!) && [...value.slice(1)].every(isVariablePart);
}

function isVariableStart(value: string): boolean {
  return /[A-Za-z_]/.test(value);
}

function isVariablePart(value: string): boolean {
  return /[A-Za-z0-9_]/.test(value);
}

function variablePrefix(value: string): string | undefined {
  const match = /^[A-Za-z_][A-Za-z0-9_]*/.exec(value);
  return match?.[0];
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

function readonlySet(values: readonly string[]): ReadonlySet<string> {
  const set = new Set(values);
  return Object.freeze({
    get size(): number {
      return set.size;
    },
    has(value: string): boolean {
      return set.has(value);
    },
    entries(): SetIterator<[string, string]> {
      return set.entries();
    },
    keys(): SetIterator<string> {
      return set.keys();
    },
    values(): SetIterator<string> {
      return set.values();
    },
    forEach(callbackfn: (value: string, value2: string, set: ReadonlySet<string>) => void, thisArg?: unknown): void {
      set.forEach((value) => {
        callbackfn.call(thisArg, value, value, this);
      });
    },
    [Symbol.iterator](): SetIterator<string> {
      return set[Symbol.iterator]();
    },
  });
}
