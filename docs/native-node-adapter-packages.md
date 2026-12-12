# Native Node adapter package handoff

## Goal

Make the Pi integration installable by non-Nix users through its native Node
plugin mechanism. The shared policy engine remains common; OpenCode continues
to use its Nix-packaged V2 plugin.

Nix remains the only policy distribution mechanism for now. No safety-core npm
package may ship policy files. A future native policy distributor should write
the existing safety-core configuration format and supply policy paths without
changing the adapter packages.

## Package boundaries

A harness integration is a package directory, not a set of modules inside the
shared engine:

- `packages/core` owns the shared policy engine, `safety-core` CLI,
  configuration loader, parser initialization, `web-tree-sitter`,
  `tree-sitter-bash.wasm`, and the interfaces an adapter implements
  (`HarnessFilePermissions`, `JudgeProvider`, `ExecutableFilesystem`).
- The core owns cross-harness protocols, including the permission prompt relay.
  `createPermissionPromptRelay` derives from the environment whether the process
  serves the endpoint or forwards to the one it inherited; adapters pass a
  prompt callback when they can show dialogs and `disableServer` when they
  cannot.
- Adapter settings live in the adapter's own file next to the shared
  `config.json` (`pi.json` today). The core never parses them, so an adapter
  can change its settings without changing the shared configuration format; it
  finds the directory through `GlobalPolicyConfig.configDirectory`, which stays
  the user-facing location even when `config.json` is a Nix store symlink.
- Harness entrypoints live in their package root; OpenCode uses
  `packages/opencode/index.ts`, while Pi uses `packages/pi/extension.ts` for
  its bundler configuration. Each package's `src/` holds modules used only by
  that harness, such as event wiring, permission translation, and judge
  transport. Harness packages depend on `@safety-core/core`; the core never
  imports a harness package.
- `@safety-core/core` resolves to `./src/index.ts` under the `bun` export
  condition and to `./dist/index.js` otherwise. Bun consumers — the adapters
  and their tests — therefore share one module instance instead of mixing
  source and build artifacts, while Node consumers keep the built entrypoint.
- A Nix extension directory therefore contains `index.ts` (a one-line
  re-export of the adapter entrypoint), `adapter/` (the harness package as laid
  out in the repository), `node_modules/@safety-core/core`, and the parser
  assets. Keeping the repository layout under `adapter/` lets the entrypoint's
  relative imports resolve unchanged.
- OpenCode support uses the V2 plugin API and is distributed as a Nix extension,
  not as an npm package; Pi additionally bundles its entrypoint into
  `packages/pi/extensions/extension.js` for native npm installation.

## Parser assets

Shipping the WASM with `@safety-core/core` is preferred over a dedicated WASM
package. Parser initialization is a core responsibility, and one package avoids
an additional asset-version and resolution contract. The core package should
resolve the bundled asset from its installed package location rather than from
an adapter-relative copied directory.

The WASM is generated during `@safety-core/core`'s `prepack` lifecycle from the
locked `tree-sitter-bash` source and pinned `tree-sitter-cli`, then checked
against its expected SHA-256 before npm creates the tarball. A source checkout
therefore needs only `npm install` and `npm pack ./packages/core`; it does not
depend on a Nix shell or a checked-in parser binary.

## OpenCode V2

The integration targets only OpenCode's native V2 plugin API. The flake exposes
the packaged plugin as `opencodeV2Plugin`, and `package.nix` provides its
entrypoint at `opencodeV2PluginFile`. The V2 plugin registers the human-only
policy reload command directly; no separate TUI companion or V1 compatibility
adapter is shipped. There is no npm install flow for OpenCode.

## Pi

`@safety-core/pi` is a Pi package with one explicit native extension entrypoint:

```json
{
  "pi": {
    "extensions": ["./extensions/extension.js"]
  }
}
```

Install it with Pi's package manager:

```sh
pi install npm:@safety-core/pi
```

Pi provides `@earendil-works/pi-coding-agent`, `@earendil-works/pi-ai`,
`@earendil-works/pi-tui`, and `typebox` to extensions. They are development-only
dependencies for type checking and are deliberately neither bundled nor runtime
dependencies of this package. `@safety-core/core` remains its sole runtime
dependency. The extension keeps its existing `/safety-core` TUI-only settings
and session-local auto-approve/judge behavior.

## Implementation work

1. Convert the repository's Node build layout into publishable package
   boundaries while retaining Nix as a consumer of the resulting artifacts.
2. Move parser asset discovery and packaging into `@safety-core/core` and test
   installation from a packed npm tarball, not only a workspace checkout.
3. Keep OpenCode's V2 extension Nix-packaged until its external package contract
   is stable.
4. Keep policies absent from every npm tarball; add a test that fails if policy
   source files are included.
5. Publish the Pi entrypoint package without moving policy sources out of Nix
   distribution.

## Research references

- Upstream plugin manifest: <https://github.com/anomalyco/opencode/blob/dev/packages/plugin/package.json>
- Experimental v2 Promise API: <https://github.com/anomalyco/opencode/blob/dev/packages/plugin/src/v2/promise/README.md>
- Experimental v2 Effect API: <https://github.com/anomalyco/opencode/blob/dev/packages/plugin/src/v2/effect/README.md>
- Pi package documentation: <https://pi.dev/docs/latest/packages>
