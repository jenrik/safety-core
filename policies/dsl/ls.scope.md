# `ls` policy scope

## Intent

Automatically permit the GNU coreutils directory-listing executables `ls`,
`dir`, and `vdir` to inspect any operand path, while refusing to treat Bash
code named after one of them as the external program. Listing reads directory
entries and file metadata; it does not execute commands or write files.

## Protected action and asset

The protected action is automatic authorization of one selected modeled
listing invocation. The protected boundary is immediate Bash command
resolution: a basename match must not authorize a local or inherited Bash
function that shadows the external listing executable. File names, directory
names, and file metadata are deliberately not protected by this policy;
the listing programs may report them for any operand path supplied to them.

## In scope

This permission policy selects invocation events whose resolved executable
basename is exactly case-sensitive `ls`, `dir`, or `vdir`. It returns `allow`
only if immediate Bash lookup resolves the invocation to `external-path`.

All argv forms are in scope and equivalent to this policy. This includes
GNU `ls [OPTION]... [FILE]...`, zero or more file or directory operands, `--`,
repeated, reordered, malformed, empty, unknown, or binding-derived arguments.
File operands may name any path. The policy does not parse options or operands.

Both an unqualified external `ls` and a path-qualified external executable
whose basename is selected are in scope. `command ls` is also in scope when
Bash models its immediate target as `external-path`; it intentionally bypasses
a shell function and invokes the external command. GNU coreutils ships `dir`
and `vdir` as aliases for `ls` with default options (`-C -b` and `-l -b`
respectively), so they share this policy's read-only classification and
selection. Neither alias changes the executable's capability set.

Prefix assignments, pipelines, standard-input producers, redirections, and
surrounding shell constructs are not restricted by this command's argv policy.
Every separately modeled command and every shell-owned file access retains its
own authorization decision. In particular, harness file permissions govern
redirection targets independently; this policy's file-operand allowance does
not authorize an attached shell redirection.

## Out of scope and threat-model exclusions

An invocation whose immediate target is `shell-function` is explicitly denied,
whether the function was declared locally in the Bash source or inherited from
the environment. The denial applies even if that function would eventually
invoke external `ls`, because this policy intentionally does not inspect or
authorize arbitrary Bash function bodies.

Selected invocations resolving to a Bash builtin or to an unresolved target
defer. Basenames other than the exact lowercase selected names, including
`l`, `list`, `lsd`, `ls.exe`, `eza`, `exa`, and `gls`, are not selected.
Bash alias definitions and expansion are outside scope because the analyzer
does not model them; if expansion yields a selected external invocation, that
resulting event is assessed normally. A `gls` installation is a packaging
spelling of GNU ls rather than a coreutils-provided alias, so it is excluded
like `gtimeout` and `gcat` in their respective scopes.

This policy does not validate option syntax, establish whether a path exists,
inspect file contents, restrict file or directory paths, limit output volume or
recursion cost, or determine command success. It does not authorize nested
command substitutions, pipeline peers, process substitutions, redirection
effects, or other commands in the source. Replacing a selected executable,
manipulating `PATH`, or deliberately bypassing this policy through another
program is outside the non-adversarial threat model.

## Assumptions and non-goals

The policy assumes that an external executable selected by basename is GNU
coreutils `ls` (or a compatible implementation) or one of its `dir`/`vdir`
aliases. The tested inventory is GNU coreutils `9.12`. Basename selection is an
operator-requested convenience, not proof of executable identity, provenance,
or integrity. The external-target check and explicit shell-function denial are
the complete modeled protection against Bash function shadowing.

The policy treats directory-entry names and file metadata as unprotected
output consistent with the `find` policy: listing a path, including a protected
secret path, does not disclose file contents. Reading bytes from those paths
through another executable remains subject to its own policy and to the
`secret-read` guard.

This is not a file-path allowlist, content-validation, output-size,
environment, pipeline, or process-sandboxing policy. It intentionally accepts
the risk that a listing executable reports arbitrary operand paths, including
recursive traversal with `-R`.

## Expected outcomes

- **permit:** every selected event with immediate target `external-path`
  returns `allow`, regardless of arguments, file operands, or invocation
  context. A full request is automatically allowed only when all other modeled
  commands and file-access checks also allow and no guard denies it.
- **defer:** selected events whose target is a builtin or unresolved return
  `defer`; unselected basenames receive no decision from this policy. Harness
  prompts, unknown file checks, and independent nested-command decisions can
  also prevent final automatic approval.
- **deny:** a selected event whose immediate target is `shell-function` returns
  `deny` with guidance to invoke the external coreutils listing executable (for
  example, `command ls`) or remove the function. This denial dominates any
  permit from another policy for the same event.

Because an `allow` requires a proven external path, this policy deliberately
leaves its executable selectors without `environmentIndependent`; an invocation
whose executable resolution is unresolved therefore defers.
