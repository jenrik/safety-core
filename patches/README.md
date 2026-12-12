# Patched Bash grammar

`tree-sitter-bash-time-coproc.patch` applies to `tree-sitter-bash` v0.25.1
(commit `a06c2e4415e9bc0346c6b86d401879ffb44058f7`). It adds explicit
`time_statement` and `coproc_statement` nodes, including a contextual external
token for reserved-word `time -p`, so safety-core does not recover reserved-word
syntax by rewriting or reparsing source.

`tree-sitter-bash-bracket-function.patch` applies first to the same pinned
grammar. It accepts `[` as a local function name. `tree-sitter-bash-heredoc.patch`
then queues multiple here-document bodies in delimiter order instead of
treating the second `<<` as a syntax error. The time/coprocess patch applies
last.

`@safety-core/core` generates and includes `tree-sitter-bash.wasm` during its
`prepack` lifecycle step. The grammar source under
`packages/core/vendor/tree-sitter-bash/` comes from the `tree-sitter-bash`
v0.25.1 npm tarball (MIT license included). It contains only the grammar,
scanner, Tree-sitter metadata, and headers needed to regenerate the parser;
native bindings, prebuilt parsers and WASM are not vendored. This lets Nix and
npm build from the same source without a second npm lockfile. The generator
uses the `tree-sitter-cli` v0.26.11 development dependency and applies all three
patches strictly. Verified native WASM digests are
`c90984199054cafd0fc81d0d8a7b0681c24c1e3d176d8155ed0ce44d887199a1`
and `eb50cd2e99de45c9ab2da59cc8ad4d3bad4449db19bcd1e25c94eccf4275d80a`
(from the earlier WASI toolchain).

After `npm install`, package the core without Nix:

```sh
npm pack ./packages/core
```

The first `tree-sitter build --wasm` invocation downloads the WASI SDK used by
the pinned CLI. The digest check makes a changed compiler or grammar input fail
closed instead of publishing a different parser. Nix independently regenerates
its grammar from the pinned `tree-sitter` 0.26.9 package, the Nix-native WASI
cross toolchain, and the same vendored grammar source. Its output SHA-256 is
`3525253b7c78703d74e51429d9ff612e9d46240da9b6ce9fb61e4ca06a48f6a2`; both
known outputs are accepted, and neither path consumes a checked-in WASM file.
The cross toolchain is built for the active Nix build host, so the same
derivation supports both x86_64-linux and aarch64-linux.

In a source checkout, run `bun run build:native-packages` before invoking the
core CLI or source adapters. `initBundledBashParser` then resolves the generated
grammar from `packages/core/` and the runtime through the root npm dependency;
packed core and standalone adapter bundles resolve the same assets from their
installed package or bundle root.
