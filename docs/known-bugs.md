# Known Bugs

## `timeout --help` and `--version` incorrectly dispatch a modeled child

The structural `timeout` handler treats `--help` and `--version` as ordinary
flags, then continues to locate a duration and child command. GNU coreutils
9.11 instead prints the requested information and exits successfully without
executing trailing words. For example, analysis of:

```sh
timeout --help 1s false
```

models both `timeout` and `false`, although GNU `timeout` exits 0 without
starting `false`. A policy that defers the informational form remains
conservative overall, but policy decisions, denials, and audit records for the
spurious child are inaccurate.

The timeout structural parser must make `--help` and `--version` terminal,
including any GNU-accepted unambiguous long-option prefixes, and emit no child
invocation for those forms. Add parser and Bash-oracle regression tests that
verify no child event is emitted.

## `env -0` and `env --null` incorrectly dispatch a modeled child

The structural `env` handler currently treats `-0` and `--null` as options that
can continue to a child command. GNU `env` rejects `-0` when a command follows,
so it does not execute that child. The analyzer nevertheless emits the child
invocation.

The resulting event and permission trace is safe-side but inaccurate: policy
evaluation can include a command that GNU `env` would never start. The likely
repair location is `packages/core/src/bash/handlers/command-env.ts`; no implementation change
has been made pending scope approval.

## Executable-basename selectors cannot also exclude shell-function declarations

Permission-policy selection currently distinguishes an invocation by its modeled
executable basename, but it cannot express a single selector that both matches
basename `env` and independently excludes or classifies a same-named Bash
function declaration. A local or imported `env` function is modeled as a
`shadowed-env-function` execution gap rather than as an external `env`
invocation.

Consequently, basename-scoped policies such as `env-command` must select only
the external invocation event and rely on the aggregate execution-gap behavior
to defer a shadowed function call. They must not combine executable and
execution-gap selectors to try to classify both cases: the runtime's
executable-selector prefilter admits invocation events only, so that mixed
selector form does not evaluate the execution-gap branch. This is conservative
today because execution gaps independently defer, but policy-specific audit
traces cannot distinguish that defer.

A future selector/runtime design should preserve OR semantics across executable
and non-invocation selector kinds, or provide an explicit predicate for an
external (non-function) execution target. Until then, policies should document
this boundary and keep their selector limited to the invocation form they
authorize.

## Eventless shell builtin work can be omitted from policy coverage

The policy event stream records modeled command invocations and execution gaps,
but some reachable shell work produces neither. A call to a locally defined
shell function whose body contains only eventless builtins can be omitted from
the stream while analysis is still reported complete.

Consequently, an otherwise covered command in the same Bash source can receive
an `allow` decision even when preceding omitted work can truncate or create a
file, mutate shell state, or shadow a later command. For example, a policy that
permits `command -v helm` can encounter a local `command` function that prevents
the lookup from being modeled as the direct builtin invocation.

The core must represent such work as policy-visible invocations or execution
gaps, or mark the analysis incomplete until it has independent coverage. Add
source-level regressions and properties for local-function bodies before
treating a zero-event or partially eventless
analysis as automatically safe.

The standalone-output-redirect part of this bug is resolved: `> output` now
produces an executable-less invocation and a harness file-modification
requirement. Without that permission check it defers, including when another
command in the same source is permitted. See
`packages/core/tests/bash-redirect-authorization.test.ts`.

## Bracket test commands are not policy-visible invocations

The Bash parser/walker currently projects the ordinary `test` builtin as an
invocation, but parses the bracket spelling `[ ... ]` as an unsupported shell
statement. For example, an analysis of:

```sh
[ -r ./file ]
```

produces an `unsupported-shell-statement` execution gap instead of an
invocation whose executable is `[` and whose argv is `-r`, `./file`, `]`.
Therefore a DSL policy selected for `[` cannot permit the command: it never
receives an event to evaluate, and the aggregate request conservatively defers.

This prevents the intended `bash-test` policy from giving equivalent treatment
to direct `test` and bracket-terminated `[`. The core needs to model the Bash
test-command syntax as a policy-visible builtin invocation, preserving its
argv, direct-builtin/function-shadowing resolution, redirections, and source
span. It must retain the parser failure/defer behavior for an unterminated
bracket command such as `[ foo`. Add direct Bash-oracle and property tests for
both spellings, metadata predicates, function shadowing, and final-`]`
validation before enabling automatic authorization for `[`.

## Resolved: here-string redirections were not projected as redirects

The Bash analyzer can model an invocation with a here-string redirection as an
otherwise ordinary invocation with an empty `redirects` collection. For
example, a policy that rejects redirects with `hasRedirect()` can still allow
`jf rt ping <<<"payload"` when no other policy event requires a prompt.

Consequently, a policy's redirect check applies only to redirects represented
in its event. It does not prove that the Bash source contains no input
redirection or expansion routed through a here-string.

Here-strings are now projected as `here-string` redirects with separate inline
content, and appear in effective descriptor context. They do not appear as
filesystem paths. Their expanded content, including Bash's final newline, is
known or explicitly unknown. Parser/walker properties compare supported forms
with Bash; packaged-CLI regressions exercise `allow`, `defer`, and `deny` through
the scoped `packages/core/tests/fixtures/redirect-input.policy.json` fixture. Existing
`hasRedirect()` checks now observe here-strings.

## Here-documents emit unsupported-shell-source gaps

The Bash analyzer does not currently model here-document bodies as descriptor
input. A source such as:

```sh
rg needle <<'EOF'
needle
EOF
```

emits an `unsupported-shell-redirect` execution gap. A nested command event may
still be modeled, but the request remains incomplete and cannot be automatically
authorized by a permission policy. The DSL cannot repair this parser limitation;
the Bash CST/walker needs structural here-document and descriptor-content
support, with Bash-oracle properties for quoted/unquoted delimiters, expansions,
multiple documents, and command/pipeline placement. Until then, here-documents
must defer even where the receiving command's own arguments otherwise match.

## Command-substitution assignment context can be omitted from nested invocation events

The Bash analyzer can model an invocation nested in a command substitution
without projecting its enclosing assignment context onto that invocation.
For example, a policy that rejects assignments on its invocation event can
still allow:

```sh
out=$(nix-prefetch-url https://example.test/source)
```

The nested `nix-prefetch-url` event currently has an empty `assignments` object,
despite the source-level command-substitution assignment. Consequently, a policy check over only the
modeled invocation cannot prove that the complete Bash source lacks these
effects. The core must propagate enclosing assignment contexts to nested events or emit an
execution gap that forces `defer`; until then, policies that rely on this proof
must explicitly declare the limitation out of scope.

## `rg` policy over-defers command-substitution output capture

The `rg` permission policy rejects invocations with Bash prefix assignments so
that a request cannot change executable lookup or inject a
`RIPGREP_CONFIG_PATH` value on the command. The walker also projects an enclosing
output-capture assignment onto the nested invocation for a source such as:

```sh
result=$(rg needle .)
```

The resulting `rg` event has `result` in its `assignments` map. DCRM currently
cannot distinguish this outer capture from an assignment prefixed to `rg`, so
the policy conservatively defers both. Do not solve this with a finite list of
variable-name exceptions. The `rg` scope records a TODO to revisit once the
analyzer exposes reliable assignment context.

This observed `rg` projection does not close the general limitation above:
assignment context is omitted on other nested-command routes. For those routes
the `rg` policy sees no assignment to reject and may allow the nested event.
Its assignment-defer guarantee is therefore limited to assignment context
present in the invocation event; it does not prove that the complete source has
no enclosing output capture.

The brace-group and subshell output-redirect part is resolved. Ordered enclosing
redirects and effective descriptor bindings propagate to child invocations;
the owning redirect event produces file-access requirements once, and temporary
bindings are restored on exit. Function redirects are evaluated at call time.

## Description-zero parsing

The Bash projection can mistake an explicit descriptor `0` for executable or
argument text without emitting an execution gap. This remains unresolved;
documenting it does not repair the parser.

For example:

```sh
0<<<accepted redirect-fixture
redirect-fixture <<<accepted 3<&0 0<&3
```

In the first form, Bash executes `redirect-fixture` with the here-string on
stdin, but the analyzer can report executable `0` and argument
`redirect-fixture`. In the second form, Bash passes no arguments, but the
analyzer can fabricate argument `0` while reporting complete analysis.

An argument-sensitive policy could therefore classify an argument or executable
that Bash does not actually use. Policies must not rely on exact executable/argv
proof for these descriptor-zero forms until the numeric descriptor boundary is
recovered structurally, or uncertainty produces an execution gap. A future fix
needs Bash-oracle properties for prefix/suffix placement, consecutive redirects,
duplication, and mixed input/output operators.

## Process-substitution argv expansions remain unknown

The Bash word expander does not execute process substitutions to discover their
runtime path or contents. A word such as `<(printf data)` is projected as
unknown (`process-substitution`), so a consumer invocation whose argv depends
on that word cannot be authorized by an argument-sensitive policy. The process
producer remains a separate invocation event and must be covered independently.
When process substitution is used as a descriptor input source instead, the
descriptor is represented as `process-substitution`, not as a file path; it
does not create a harness file-permission request. Both producer and consumer
invocations still require authorization.

## Redirect and input authorization boundary

The implemented boundary is:

- The core models reachable supported shell redirects, including standalone
  redirects and redirects owned by builtins or compound commands. Unmodeled
  work remains an execution gap rather than disappearing from coverage.
- File-backed shell redirects use a core interface for checking the harness's
  file read/write permissions. Relative paths resolve against the execution
  working directory; the harness's workspace boundary remains a separate fact.
  Every file-open effect requires coverage, even if a later redirect replaces
  that descriptor's destination.
- In OpenCode, a file modification matching native `edit` permission `ask`
  contributes `defer`, not automatic approval or a separate interactive file
  approval request. `deny` blocks the request; `allow` satisfies only the file
  permission check and cannot override a command-policy denial. Applicable
  native `read` and `external_directory` checks must also be respected.
- Here-strings are command input, not user-file access requests. Policies have
  visibility into their expanded content or explicit unknown content, and may
  approve or defer based on whether that input affects the accepted command
  form. Modeling preserves Bash's appended newline and supported expansion semantics
  without executing substitutions to discover their output.
- Pipes and process substitutions, such as `foo | bar` and `foo <(bar)`, stay
  within command analysis: both `foo` and `bar` require invocation coverage.
  Their connection is not a harness file-permission request. Actual file
  redirects inside either command still require their own file checks.
- Command policies may condition approval on the effective input/output
  redirect context. For example, a configured policy may defer
  `kubectl apply -f -` with unknown input but accept it with an explicitly
  trusted file input redirect, subject to harness read permission. Trust in
  input for a command is distinct from permission to read that input.

The public core interface is `HarnessFilePermissions.check`; the asynchronous
`checkBashFilePermissions` step combines its results with the pure command-policy
decision. Offline evaluation exposes pending `fileAccesses` and defers. v2 DSL
descriptor predicates and input references are documented in
[Policy DSL](policy-dsl.md#redirects-descriptors-and-harness-file-permissions).

OpenCode stores the complete source, execution directory, aggregate command
verdict, and individual file verdicts in one preflight record per tool call.
The combined verdict is the most restrictive of the command and file verdicts:
`deny` wins over `defer`, which wins over `allow`. File `ask` maps to `defer`.
Native Bash denial remains a veto; combined `defer` uses the existing
whole-request Bash `ask` flow, not a separate file prompt. Automatic approval
requires a complete cached preflight record, never a reduced native command
pattern. Generations are correlated through opaque execution identity, and a
per-call ledger retains every outstanding generation. Overlapping retries and
uncorrelated terminal callbacks retain `ask` until every generation is retired.
Retiring a newer execution cannot erase an older pending file check, and a stale
completion cannot remove a newer generation. Invalidated records cannot
revive automatic approval. `/dev/null` has no permission exemption: its reads and writes require
the corresponding harness file checks.

Extracting file accesses from command arguments is outside this session's
scope. See [Known limitations](known-limitations.md) for that boundary and the
possible future policy-declared file/directory effects interface.

## Transparent wrappers that the engine does not deconstruct

The Bash walker models a supported transparent wrapper with a structural wrapper
handler so that both the wrapper and its wrapped child become separately
authorized policy events. For example `strace foo` should model an `strace`
event and a `foo` event, so a policy that permits each command on its own also
permits the wrapped form and no command policy has to reason about `strace`.

A transparent wrapper whose grammar the engine does not recognize is an engine
limitation, not a policy concern. When such a wrapper is not deconstructed, the
wrapped command may not be modeled as its own event, so automatic authorization
must not depend on it. Policies must not encode wrapper-specific workarounds;
affected scopes should state the wrapper as an accepted engine limitation and
rely on aggregate `defer`. The core should extend
`packages/core/src/bash/handlers/wrappers.ts` and the individual
`packages/core/src/bash/handlers/command-*.ts`
wrappers to cover each supported transparent wrapper, with Bash-oracle property
tests showing that both the wrapper and the child are emitted.

## Resolved: nested harness prompt socket should be set at core initialization

Running tests from an agent inherited the agent's prompt endpoint, so defers
raised by tests propagated up to the user.

`createPermissionPromptRelay` now derives the server/client role from an
injectable environment, accepts a `role` override, can disable serving, and only
mutates the environment it was given. `PiExtensionDependencies` and
`OpenCodeV2PluginDependencies` accept the same environment and use it for
configuration discovery, policy environment facts, and the prompt relay. The
adapter tests inject a test-local environment instead of clearing or mutating
`SAFETY_CORE_PROMPT_SOCKET` and `SAFETY_CORE_PROMPT_ROOT_PID` in `process.env`,
so a test run no longer depends on the environment that started it.
