# `ls` policy scope

## Intent

Make GNU coreutils directory listings prompt-free for `ls` and its `dir` and
`vdir` command aliases. The operator accepts arbitrary listing arguments,
environment-prefix assignments, and shell redirections; separate command and
file-access authorization remains in force.

## Tool identity and version

The governed implementation is GNU coreutils `ls`, distributed in GNU
coreutils; the pinned upstream implementation is
[`src/ls.c` at v9.12](https://github.com/coreutils/coreutils/blob/v9.12/src/ls.c).
The project repository is <https://git.sv.gnu.org/cgit/coreutils.git/>. The command aliases
`dir` and `vdir` are included because GNU coreutils ships them as `ls` aliases
with default options `-C -b` and `-l -b`. A same-named non-GNU implementation
is not proven to be GNU coreutils by this policy.

The grammar and tests target GNU coreutils 9.12, confirmed by the installed
`ls --version` output `(GNU coreutils) 9.12`. The reviewed CLI artifact is the
9.12 `ls --help` output, whose SHA-256 is
`b36d5f2cdb2f4fd0c790623a0f543b3d087b88253b66312c98ea3acfba068363`
(captured with `ls --help | sha256sum`); upgrading requires capturing and
checksumming the new version's `--version` and `--help`, checking its
source/tag and option inventory, then revising this scope and tests. The prior
breaking release is coreutils 8.32
(the 9.0 major release); this policy does not target an older release, so no
newer breaking release applies. This scope covers 9.12 and compatible later
releases only. A known or future breaking release that changes `ls` behavior or
the authorized command set is out of scope until re-pinned and re-reviewed.

## Protected action and asset

The permission layer authorizes directory entry and metadata listings for
arbitrary operands. It does not authorize reading file contents. The important
boundary is that only a resolved external executable with a selected basename
is allowed, not an `ls`/`dir`/`vdir` Bash function or unresolved command.
Unlike the ordinary read-only listing, shell redirections can write, truncate,
append, or read files; the operator explicitly accepts those requested shell
effects, subject to independent harness file permissions for each file access.

## In scope

The policy selects case-sensitive executable basename `ls`, `dir`, or `vdir`
using the `basename` projection. It does not require the unqualified spelling:
path-qualified executable spellings with one of those basenames also match.
The policy requires `executionTargetIs("external-path")`; local and inherited
function shadowing, builtins, and unresolved targets cannot be allowed.
`command ls` may match when its immediate target is external-path. `builtin`
lookup cannot authorize these external programs. Matching is exact and
case-sensitive. The basename identity tier assumes the selected executable is
the reviewed GNU implementation; it does not prove binary provenance or resist
PATH manipulation.

The policy parses the exact full GNU coreutils 9.12 option spellings below,
accepting repeated options and option words before or after operands. Recognized
options are accepted with their documented arity; required values are consumed
but not syntax-validated, leaving invalid-value rejection to `ls`. Optional
values are accepted only in attached forms, matching GNU option behavior.
No-option invocations and arbitrary statically known, non-empty operands are
accepted. `--` ends option parsing; all subsequent statically known, non-empty
words are operands, including dash-prefixed names. Before `--`, unknown
dash-prefixed words defer. Empty or binding-derived argv words defer. Operands
may name any path; recursive listings and arbitrary output volume are accepted.
Every successful permit reaches `atEndOfArguments()`.

The complete 9.12 option inventory is: `-a/--all`, `-A/--almost-all`,
`--author`, `-b/--escape`, `--block-size=SIZE`, `-B/--ignore-backups`, `-c`,
`-C`, `-d/--directory`, `-D/--dired`, `-F/--classify[=WHEN]`, `--file-type`,
`--format=WORD`, `--full-time`, `--group-directories-first`, `-f`, `-g`,
`-G/--no-group`, `-h/--human-readable`, `--si`,
`-H/--dereference-command-line`,
`--dereference-command-line-symlink-to-dir`, `--hide=PATTERN`,
`--hyperlink[=WHEN]`, `-i/--inode`, `-I/--ignore=PATTERN`,
`-k/--kibibytes`, `-l`, `-L/--dereference`, `-m`,
`-n/--numeric-uid-gid`, `-N/--literal`, `-o`,
`--indicator-style=WORD`, `-p` (the slash-indicator short form),
`-q/--hide-control-chars`, `-Q/--quote-name`,
`--quoting-style=WORD`, `-r/--reverse`, `-R/--recursive`, `-s/--size`,
`-S`, `--sort=WORD`, `-t`, `-T/--tabsize=COLS`, `--time=WORD`,
`--time-style=TIME_STYLE`, `-u`, `-U`, `-v`, `-w/--width=COLS`, `-x`, `-X`,
`-Z/--context`, `--zero`, `--show-control-chars`, `--color[=WHEN]`, `-1`,
`--help`, and `--version`. Short-option clusters are accepted; a required
short-option value may be attached to its option or consumed from the rest of
the cluster. Required values may also be separate or use `--name=value`.
Optional `--classify`, `--color`, and `--hyperlink` values are attached-only.
Unique long-option abbreviations accepted by GNU getopt are deliberately not
modeled and defer; exact documented spellings are the authorized forms.
`--help` and `--version` are recognized and permitted.

Recognized options are interpreted as options wherever they occur before `--`,
even when `POSIXLY_CORRECT` would make GNU getopt treat a later one as an
operand. This is an accepted lexical over-approximation: the policy only
authorizes listing and does not infer a different protected action from the
word's option-vs-operand interpretation.

Any command-prefix assignments are allowed. Any shell redirection form is
allowed at this command-policy layer, including input and output redirects,
descriptor redirects, here-strings, and modeled process/pipeline input forms.
This permission does not override separately modeled events, harness file
permissions, or other policies. Environment variables are not inspected or
required known for this policy's decision; inherited or script-written
variables may affect output. Executable resolution still depends on the
initial environment, especially `PATH`: the selectors do not set
`environmentIndependent`. When path resolution is unavailable the policy event
may classify an `external-path` target, but its incomplete executable identity
causes the combined CLI decision to defer; no final automatic authorization is
granted. Function-resolved invocations are never covered by that selector
opt-in.

The policy recognizes the supported structural command event, not shell text.
Supported transparent wrappers are deconstructed by the engine, so wrapper and
wrapped command are each authorized on their own; unmodeled wrappers do not
provide that guarantee (see `docs/known-limitations.md`). This policy
accepts only the enumerated option spellings and parses their arity, but
deliberately does not validate option-value syntax or command success; `ls`
itself rejects invalid values.

## Out of scope and threat-model exclusions

Selected events that resolve to `shell-function`, `builtin`, or `unresolved`
defer. Any basename other than exact lowercase `ls`, `dir`, or `vdir` is not
selected; this includes `gls`, `eza`, `exa`, `lsd`, and path names whose
basename differs. Deliberate bypass through a different executable, direct API,
or transport is outside the non-adversarial threat model.

This policy does not validate option-value syntax, operands beyond known,
non-empty lexical words, output contents, filesystem existence, traversal cost,
or output volume. A future release adding an option fails closed until its
inventory and grammar are re-pinned and reviewed. Replacements, PATH
manipulation, aliases not modeled by the engine, and unmodeled wrappers do not
inherit this authorization.

Accepted over-deferrals include function-resolution cases and any unrelated
command/file event or harness check that independently needs operator review.
Long-option abbreviations and `POSIXLY_CORRECT` are the finite lexical
exceptions: abbreviations defer because the grammar uses exact finite spellings;
the environment variable is not gated because recognized words remain harmless
listing operands if GNU getopt interprets them differently.

## Assumptions and non-goals

The policy relies on the engine's immutable invocation event, executable
basename projection, Bash target-resolution facts, word-level option parsing,
and independent file-access checks. The accepted identity tier is basename
matching and assumes it resolves
to GNU coreutils 9.12 or a compatible implementation; a same-named replacement
is not distinguished. The operator accepts arbitrary persistent effects of
redirections, including target creation/truncation, only where harness file
permissions also allow them. This policy does not establish data integrity,
confidentiality of terminal output, executable integrity, command success, or
safe resource consumption. See `docs/known-bugs.md` and
`docs/known-limitations.md` for engine gaps and exclusions.

No folds are required or declared; argv is parsed through option declarations
and state transitions, not a fold. Redirects, assignments, provenance, and
environment do not affect the executable selection.

CLI evidence was collected with `safety-core explain --json` using a sanitized
environment and an explicit temporary configuration selecting this policy.
`ls --color=auto -lw80 .` and `ls . --recursive` produced external-path
invocation events and policy `allow`, including attached/cluster values and
options after operands. `ls --not-a-real-option` and `ls --width` produced
policy `defer` for an unknown option and a missing required value.
`ls(){ :; }; ls -la .` produced a shell-function event and a nested `:` builtin
event, with policy and overall `defer`. `COLUMNS=120 ls -la .` produced one
external-path event and `allow`, with the assignment present in the event.
`ls . > /tmp/ls-policy-output` produced an external-path event and policy
`allow`, while the independent file-access check was unknown and the combined
result was `defer`. With `--env-mode filtered` and no supplied `PATH`,
`ls -la .` produced an invocation with incomplete executable identity
(`failure: path-unavailable`); the permission trace classified the event as
allowed, but the overall CLI decision was `defer`. The companion unit test with
an unavailable initial environment produced an `unresolved` target and overall
`defer`.

## Expected outcomes

- **permit:** selected external-path `ls`, `dir`, or `vdir` invocations are
  allowed regardless of argv, assignments, or modeled redirections. A combined
  request is automatically allowed only if every other modeled event and every
  harness file-access check also allows.
- **defer:** selected function, builtin, or unresolved targets defer. Unselected
  commands receive no decision from this policy. Unknown/unsupported execution
  evidence, independent command decisions, and harness file checks may also
  defer the overall request.
- **deny:** this policy declares no deny rule; independent guards may still deny.
