# Native Node adapter package handoff

## Goal

Make both harness integrations installable by non-Nix users through their
native package mechanisms: Pi packages and OpenCode V2 plugins, from npm or a
Git source. The shared policy engine remains common, and Nix remains a
supported consumer of the same artifacts.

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
- Harness entrypoints live in their package root as TypeScript sources:
  OpenCode uses `packages/opencode/index.ts`, Pi uses
  `packages/pi/extension.ts`. Each package's `src/` holds modules used only by
  that harness, such as event wiring, permission translation, and judge
  transport. Both harnesses load TypeScript package entrypoints directly, so
  neither adapter ships a prebuilt bundle and both work from a source checkout.
  Harness packages depend on `@safety-core/core`; the core never imports a
  harness package.
- `@safety-core/core` resolves to `./src/index.ts` under the `bun` export
  condition and to `./dist/index.js` otherwise. Bun consumers — the adapters
  and their tests — therefore share one module instance instead of mixing
  source and build artifacts, while Node consumers keep the built entrypoint.
- The core package root is the adapter contract, not a barrel for implementation
  modules. It exports `DefaultHarnessCore` and intentional data types; adapters
  construct it and route core behavior through the `HarnessCore` interface so
  tests can substitute the implementation. Core and adapter unit tests may import
  internal parsers, policy loaders, audit and protocol helpers from their
  owning modules, but never through the package root.
- A Nix extension directory therefore contains `index.ts` (a one-line
  re-export of the adapter entrypoint), `adapter/` (the harness package as laid
  out in the repository), `node_modules/@safety-core/core`, and the parser
  assets. Keeping the repository layout under `adapter/` lets the entrypoint's
  relative imports resolve unchanged.
- Each harness package is a self-contained distribution unit. `npm pack` and a
  split Git repository expose the same files: the entrypoint, `src/`, and an
  exact dependency on the published `@safety-core/core`. The monorepo root is
  not an install target for either harness because its workspace layout places
  the entrypoints below the repository root; publish or split the packages
  instead.

## Parser assets

Shipping the WASM with `@safety-core/core` is preferred over a dedicated WASM
package. Parser initialization is a core responsibility, and one package avoids
an additional asset-version and resolution contract. The core package should
resolve the bundled asset from its installed package location rather than from
an adapter-relative copied directory.

The WASM is generated during `@safety-core/core`'s `prepack` lifecycle from the
vendored `tree-sitter-bash` source and pinned `tree-sitter-cli`, then checked
against its expected SHA-256 before npm creates the tarball. A source checkout
therefore needs only `npm install` and `npm pack ./packages/core`; it does not
depend on a Nix shell or a checked-in parser binary.

## OpenCode V2

The integration targets only OpenCode's native V2 plugin API. The flake exposes
the packaged plugin as `opencodeV2Plugin`, and `package.nix` provides its
entrypoint at `opencodeV2PluginFile`. The V2 plugin registers the human-only
policy reload command directly; no separate TUI companion or V1 compatibility
adapter is shipped. The package is an ordinary npm package whose `.` export
OpenCode's V2 loader resolves as its server part, so it installs with:

```sh
opencode plugin add @safety-core/opencode
```

OpenCode installs the package under its own npm cache, resolves the entrypoint,
and appends the package to `plugins` in the global `opencode.json`. The
plugin's default export is `{ id: "safety-core", setup }`, which is the shape
the V2 loader validates.

## Pi

`@safety-core/pi` is a Pi package with one explicit native extension entrypoint:

```json
{
  "pi": {
    "extensions": ["./extension.ts"]
  }
}
```

Install it with Pi's package manager:

```sh
pi install npm:@safety-core/pi
```

Pi loads the TypeScript entrypoint directly, which keeps the published tarball
and a Git checkout identical. A prebuilt `extension.js` bundle was removed: it
existed only for npm, so a Git source install loaded nothing.

Pi provides `@earendil-works/pi-coding-agent`, `@earendil-works/pi-ai`,
`@earendil-works/pi-tui`, and `typebox` to extensions. They are development-only
dependencies for type checking and are deliberately neither bundled nor runtime
dependencies of this package: Pi resolves them from its own extension loader.
`@safety-core/core` remains its sole runtime dependency. The extension keeps
its existing `/safety-core` TUI-only settings and session-local
auto-approve/judge behavior.

## Git sources

Both harnesses also install from a Git source, with one constraint: a Git
source installs a repository root, so each adapter package needs its own
repository (or tag) and cannot point at a subdirectory of this monorepo.

```sh
pi install git:github.com/<owner>/safety-core-pi
opencode plugin add git+https://github.com/<owner>/safety-core-opencode
```

The cloned package installs its exact `@safety-core/core` dependency from the
registry, so `@safety-core/core` must be published before a Git install
succeeds. Everything the adapter needs is tracked source: no build step, no
`prepack`, and no generated parser or bundle. Tests materialize each package
directory as a standalone Git repository, serve it over dumb HTTP together
with a local registry, and run the real installers.

## Implementation work

1. Convert the repository's Node build layout into publishable package
   boundaries while retaining Nix as a consumer of the resulting artifacts.
2. Move parser asset discovery and packaging into `@safety-core/core` and test
   installation from a packed npm tarball, not only a workspace checkout.
3. Publish the OpenCode V2 plugin package alongside the Pi package; both keep
   their Nix artifacts.
4. Keep policies absent from every npm tarball; add a test that fails if policy
   source files are included.
5. Test native installation from both npm tarballs and Git sources without
   moving policy sources out of Nix distribution.

## Research references

- Upstream plugin manifest: <https://github.com/anomalyco/opencode/blob/dev/packages/plugin/package.json>
- Experimental v2 Promise API: <https://github.com/anomalyco/opencode/blob/dev/packages/plugin/src/v2/promise/README.md>
- Experimental v2 Effect API: <https://github.com/anomalyco/opencode/blob/dev/packages/plugin/src/v2/effect/README.md>
- Pi package documentation: <https://pi.dev/docs/latest/packages>
