{
  lib,
  stdenv,
  buildNpmPackage,
  nodejs_22,
  esbuild,
  gnused,
  pkgs,
}:
# Shared TypeScript core for the LLM safety hook, plus per-harness artifacts
# that wrap it for claude-code, pi, and opencode.
#
# Design notes
# ------------
# * The core lives under ./src. Each ./adapters/<harness>.ts (or subdirectory)
#   wires the core into a harness-specific API.
#
# * Pi and opencode load TypeScript at runtime. Their adapters import
#   `../src/index.js` relative to themselves — but when the adapter is loaded
#   through a symlink, jiti resolves relative imports from the symlink
#   location, not the realpath.  To avoid this we package each extension as a
#   *directory* with an index.ts at the root, rewriting adapter imports from
#   `../src/` to `./src/`.  The directory symlink means index.ts and src/ are
#   children of the symlink target, so relative resolution works regardless
#   of whether jiti resolves symlinks.
#
# * Claude Code invokes hooks as bare commands, so its adapters must be
#   self-contained node scripts. We esbuild-bundle each hook script into an
#   executable .mjs with a pinned node shebang; no runtime resolution needed.
#
# * Shell parsing is backed by tree-sitter-bash via web-tree-sitter (pure JS
#   WASM runtime — no native addons). We bundle the runtime and grammar WASM
#   files alongside the code. The web-tree-sitter JS module is placed in a
#   node_modules/ directory so Node's bare-specifier resolution finds it.
#   Both packages come from a dedicated dependency-only package manifest via
#   buildNpmPackage rather than hand-vendored fetchurl tarballs. Keeping this
#   lock separate prevents npm workspace entrypoints from becoming Nix runtime
#   dependencies.
let
  # ── npm dependencies ──────────────────────────────────────────────────
  nodeModules = buildNpmPackage {
    pname = "safety-core-deps";
    version = "0.0.0";
    src = ./nix/npm-deps;
    nodejs = nodejs_22;
    npmDepsHash = "sha256-35Nz4ShZeD/WIQecEHcBMBdLbhh+M7/oZ0bNgc0H2TU=";
    dontNpmBuild = true;
    # tree-sitter-bash ships native-binding install scripts we don't need.
    npmFlags = [ "--ignore-scripts" ];
    installPhase = ''
      mkdir -p $out/node_modules
      mkdir -p $out/node_modules/@bufbuild
      cp -r node_modules/@bufbuild/protobuf $out/node_modules/@bufbuild/
      cp -r node_modules/commander $out/node_modules/
      cp -r node_modules/web-tree-sitter $out/node_modules/
      cp -r node_modules/tree-sitter-bash $out/node_modules/
    '';
  };

  # This invocation remains lazy until a runtime package requests the grammar,
  # avoiding cross-toolchain evaluation for DSL-only module configuration.
  patchedGrammar = import ./nix/patched-bash-grammar.nix {
    inherit nodeModules pkgs;
  };

  # Lay out the files we need so that Node module resolution works
  # (`import "web-tree-sitter"` resolves to node_modules/web-tree-sitter/,
  # which carries its own package.json + exports map).
  wasmAssets = stdenv.mkDerivation {
    name = "safety-core-wasm";
    dontUnpack = true;
    installPhase = ''
      mkdir -p $out/node_modules
      mkdir -p $out/node_modules/@bufbuild
      cp -r ${nodeModules}/node_modules/@bufbuild/protobuf $out/node_modules/@bufbuild/
      cp -r ${nodeModules}/node_modules/web-tree-sitter $out/node_modules/
      cp ${patchedGrammar}/tree-sitter-bash.wasm $out/tree-sitter-bash.wasm
    '';
  };

  src = ./src;
  data = ./data;
  policyArtifacts = import ./nix/dsl-policies.nix { inherit lib stdenv; };
  inherit (policyArtifacts) policySources dslPolicies;
  checkPrPolicy = mkGhPrCreateDslPolicy {
    allowedRepositories = [ "acme/widgets" ];
    allowedOrganizations = [ ];
  };
  checkPolicySources = dslPolicies.all ++ [ "${checkPrPolicy}/gh-pr-create.policy.json" ];
  checkConfig = builtins.toJSON {
    version = 1;
    policies = checkPolicySources;
    projectPolicies = {
      mode = "all";
    };
    bashAnalysis = {
      maxFunctionDepth = 8;
      maxNestedScriptDepth = 8;
      maxSteps = 100;
      maxWorkItems = 100;
    };
  };
  core = stdenv.mkDerivation {
    pname = "safety-core-core";
    version = "0";
    dontUnpack = true;
    nativeBuildInputs = [ esbuild ];
    doInstallCheck = true;
    installPhase = ''
      mkdir -p $out/bin
      cp -r ${src} $out/src
      cp -r ${data} $out/data
      cp -r ${wasmAssets}/node_modules $out/node_modules
      chmod -R u+w $out/node_modules
      cp -r ${nodeModules}/node_modules/commander $out/node_modules/
      cp ${wasmAssets}/tree-sitter-bash.wasm $out/tree-sitter-bash.wasm
      esbuild --bundle --platform=node --format=esm --target=node20 --external:web-tree-sitter --external:@bufbuild/protobuf --outfile="$out/bin/safety-core" --banner:js='#!${nodejs_22}/bin/node' "$out/src/cli.ts"
      chmod -R u+w $out/node_modules/commander
      rm -rf $out/node_modules/commander
      chmod +x $out/bin/safety-core
    '';
    installCheckPhase = ''
      runHook preInstallCheck
      mkdir -p config/safety-core
      cat > config/safety-core/config.json <<'EOF'
      ${checkConfig}
      EOF
      test "$(
        SAFETY_CORE_CONFIG_HOME="$PWD/config" $out/bin/safety-core validate \
          | grep -Ec '^[0-9a-f]{64}  /nix/store/'
      )" -eq ${toString (builtins.length checkPolicySources)}
      SAFETY_CORE_CONFIG_HOME="$PWD/config" $out/bin/safety-core explain --json -- 'git --version' \
        > "$TMPDIR/explain-git.json"
      grep -q '"decision": "allow"' "$TMPDIR/explain-git.json"
      SAFETY_CORE_CONFIG_HOME="$PWD/config" $out/bin/safety-core explain --json -- 'cat credentials.json' \
        > "$TMPDIR/explain-cat.json"
      grep -q '"decision": "deny"' "$TMPDIR/explain-cat.json"
      SAFETY_CORE_CONFIG_HOME="$PWD/config" $out/bin/safety-core explain --json -- 'echo uncovered' \
        > "$TMPDIR/explain-echo.json"
      grep -q '"decision": "defer"' "$TMPDIR/explain-echo.json"

      mkdir -p project/.safety-core invalid/safety-core
      printf '%s\n' '{"version":1,"policies":["project.policy.json"]}' > project/.safety-core/config.json
      printf '%s\n' '{"language":"safety-core/bash-policy-v1","layer":"permission","select":[{"kind":"invocation"}],"registers":{},"folds":{},"options":{},"fragments":{},"start":"start","states":{"start":{"cases":[],"default":{"decision":"ignore"},"end":{"decision":"allow","reason":["project additive allow"]}}}}' > project/project.policy.json
      (
        cd project
        SAFETY_CORE_CONFIG_HOME="$PWD/../config" $out/bin/safety-core explain --json -- 'project-additive' \
          > "$TMPDIR/explain-project.json"
      )
      grep -q '"decision": "allow"' "$TMPDIR/explain-project.json"
      printf '%s\n' '{"version":1,"policies":["/missing.policy.json"],"projectPolicies":{"mode":"disabled"},"bashAnalysis":{"maxFunctionDepth":8,"maxNestedScriptDepth":8,"maxSteps":100,"maxWorkItems":100}}' > invalid/safety-core/config.json
      if SAFETY_CORE_CONFIG_HOME="$PWD/invalid" $out/bin/safety-core validate > /dev/null 2>&1; then
        echo "invalid policy source unexpectedly loaded" >&2
        exit 1
      fi
      runHook postInstallCheck
    '';
  };
  # A package-shaped view of the core lets native Pi and OpenCode artifacts
  # resolve parser assets from @safety-core/core, just like npm tarballs.
  coreNodePackage = stdenv.mkDerivation {
    name = "safety-core-core-node-package";
    dontUnpack = true;
    installPhase = ''
      mkdir -p $out
      cp -r ${core}/src $out/
      cp -r ${core}/data $out/
      cp ${core}/tree-sitter-bash.wasm $out/
      cat > $out/package.json <<'EOF'
      {"name":"@safety-core/core","type":"module","exports":"./src/index.ts"}
      EOF
    '';
  };

  # Package a harness adapter as a directory extension (index.ts at root +
  # src/ + data/ + node_modules/ + WASM).  Rewrites `../src/` → `./src/` and
  # `../data/` → `./data/` in the adapter so it works when placed as
  # index.ts at the root of the output directory.
  mkExtensionDir =
    {
      name,
      adapterFile,
      corePackage,
      localAdapterModules ? [ ],
    }:
    stdenv.mkDerivation {
      name = "safety-core-${name}";
      dontUnpack = true;
      installPhase = ''
        mkdir -p $out

        # Copy web-tree-sitter node_modules (for bare-specifier resolution).
        cp -r ${wasmAssets}/node_modules $out/

        # Copy WASM files to root (referenced by initBashParser).
        cp ${wasmAssets}/tree-sitter-bash.wasm $out/

         # Copy shared source and data.
         cp -r ${src} $out/src
         cp -r ${data} $out/data

         # Native package adapters resolve their shared implementation through
         # the same package boundary as the published npm artifact.
         if [ -n "${corePackage}" ]; then
           chmod u+w $out/node_modules
           mkdir -p $out/node_modules/@safety-core
           cp -r ${corePackage} $out/node_modules/@safety-core/core
         fi

          # Place the adapter as index.ts at the root, rewriting imports so they
          # resolve relative to the new location.
          ${gnused}/bin/sed 's|../src/|./src/|g; s|../data/|./data/|g' ${adapterFile} > $out/index.ts
          ${lib.concatMapStringsSep "\n" (
            module: "cp ${module} $out/${baseNameOf module}"
          ) localAdapterModules}
      '';
    };

  piDir = mkExtensionDir {
    name = "pi";
    adapterFile = ./packages/pi/extension.ts;
    corePackage = coreNodePackage;
  };
  # OpenCode v1 and v2 receive independent extension directories. They share
  # behavior today but must remain separately packageable as their APIs evolve.
  opencodePlugin = mkExtensionDir {
    name = "opencode";
    adapterFile = ./adapters/opencode.ts;
    corePackage = coreNodePackage;
    localAdapterModules = [ ./adapters/opencode-judge.ts ];
  };
  opencodeV2Plugin = mkExtensionDir {
    name = "opencode-v2";
    adapterFile = ./adapters/opencode-v2.ts;
    corePackage = coreNodePackage;
    localAdapterModules = [ ./adapters/opencode-judge.ts ];
  };
  opencodeTuiPlugin = mkExtensionDir {
    name = "opencode-tui";
    adapterFile = ./adapters/opencode-tui.ts;
    corePackage = coreNodePackage;
  };

  # Trusted code policies are compiled independently. The loader rejects
  # relative imports, so every artifact must be self-contained at this boundary.
  mkCodePolicy =
    name: entry:
    stdenv.mkDerivation {
      pname = "safety-core-${name}-policy";
      version = "0";
      src = ./.;
      nativeBuildInputs = [ esbuild ];
      doInstallCheck = true;
      installPhase = ''
        mkdir -p $out
        esbuild \
            --bundle \
            --platform=node \
            --format=esm \
            --target=node20 \
            --outfile="$out/${name}.policy.mjs" \
            "$src/${entry}"
          if grep -Eq '^[[:space:]]*(import|export[[:space:]].*from)[[:space:]]' "$out/${name}.policy.mjs"; then
            echo "bundled policy retained a runtime import" >&2
            exit 1
          fi
      '';
      installCheckPhase = ''
        runHook preInstallCheck
        ${nodejs_22}/bin/node --input-type=module -e '
          const policy = (await import(process.argv[1])).default;
          if (!Object.isFrozen(policy) || policy.apiVersion !== 1 || typeof policy.evaluate !== "function") process.exit(1);
        ' "$out/${name}.policy.mjs"
        runHook postInstallCheck
      '';
    };
  mkGhPrCreateDslPolicy =
    { allowedRepositories, allowedOrganizations }:
    stdenv.mkDerivation {
      pname = "safety-core-gh-pr-create-dsl-policy";
      version = "0";
      src = ./.;
      nativeBuildInputs = [ nodejs_22 ];
      installPhase = ''
        mkdir -p $out
        ${nodejs_22}/bin/node ${./scripts/render-gh-pr-create-dsl.mjs} '${
          builtins.toJSON { inherit allowedRepositories allowedOrganizations; }
        }' > "$out/gh-pr-create.policy.json"
      '';
    };
in
{
  # Directory containing index.ts + src/ + WASM assets.  Home-manager
  # symlinks this as ~/.pi/agent/extensions/safety-hook/ so pi discovers
  # index.ts inside it.
  piExtensionDir = piDir;

  # Path to the OpenCode v1 adapter .ts file inside a store directory that also
  # contains ./src/, node_modules/, and WASM assets.
  opencodePluginFile = "${opencodePlugin}/index.ts";
  # Equivalent packaged artifact for the OpenCode v2 plugin API.
  opencodeV2PluginFile = "${opencodeV2Plugin}/index.ts";
  # Human-only TUI companion that emits the reload action to either server adapter.
  opencodeTuiPluginFile = "${opencodeTuiPlugin}/index.ts";
  inherit opencodePlugin opencodeV2Plugin opencodeTuiPlugin;

  codePolicies = {
    apiFixture = mkCodePolicy "api-fixture" "policies/code/api-fixture.policy.ts";
  };

  inherit
    core
    dslPolicies
    policySources
    mkGhPrCreateDslPolicy
    ;

  # Compatibility alias for Home Manager and callers using the former name.
  safetyCoreCli = core;

  # Standalone bundled hook scripts for claude-code. Produces a directory of
  # executable .mjs files matching the original .py names one-for-one.
  claudeCodeHooks = stdenv.mkDerivation {
    pname = "claude-code-safety-hooks";
    version = "0";
    src = ./.;
    nativeBuildInputs = [ esbuild ];
    doCheck = true;
    buildPhase = ''
      runHook preBuild
      mkdir -p $out

      # Copy WASM assets into the output directory so bundled adapters can
      # find them at runtime (relative to their own location).
      cp -r ${wasmAssets}/node_modules $out/
      cp ${wasmAssets}/tree-sitter-bash.wasm $out/

      for f in adapters/claude-code/*.ts; do
        name=$(basename "$f" .ts)
        # Underscore-prefixed files are shared internals, not hook entrypoints.
        case "$name" in _*) continue ;; esac
        esbuild \
          --bundle \
          --platform=node \
          --format=esm \
          --target=node20 \
           --external:web-tree-sitter \
           --external:@bufbuild/protobuf \
           --alias:@safety-core/core=./src/index.ts \
          --outfile="$out/$name.mjs" \
          --banner:js='#!${nodejs_22}/bin/node' \
          "$f"
        chmod +x "$out/$name.mjs"
      done
      runHook postBuild
    '';
    checkPhase = ''
      runHook preCheck
      mkdir -p "$TMPDIR/config/safety-core" "$TMPDIR/state"
      cat > "$TMPDIR/config/safety-core/config.json" <<'EOF'
      ${checkConfig}
      EOF
      printf '%s' '{"hook_event_name":"SessionStart","session_id":"packaged-check","cwd":"'"$TMPDIR"'"}' \
        | SAFETY_CORE_CONFIG_HOME="$TMPDIR/config" SAFETY_CORE_STATE_HOME="$TMPDIR/state" "$out/bash_policy.mjs"
      printf '%s' '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git --version"},"session_id":"packaged-check","cwd":"'"$TMPDIR"'"}' \
        | SAFETY_CORE_CONFIG_HOME="$TMPDIR/config" SAFETY_CORE_STATE_HOME="$TMPDIR/state" "$out/bash_policy.mjs" \
        | grep -q '"permissionDecision":"allow"'
      printf '%s' '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"cat credentials.json"},"session_id":"packaged-check","cwd":"'"$TMPDIR"'"}' \
        | SAFETY_CORE_CONFIG_HOME="$TMPDIR/config" SAFETY_CORE_STATE_HOME="$TMPDIR/state" "$out/bash_policy.mjs" \
        | grep -q '"permissionDecision":"deny"'
      test -z "$(printf '%s' '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo uncovered"},"session_id":"packaged-check","cwd":"'"$TMPDIR"'"}' \
        | SAFETY_CORE_CONFIG_HOME="$TMPDIR/config" SAFETY_CORE_STATE_HOME="$TMPDIR/state" "$out/bash_policy.mjs")"
      runHook postCheck
    '';
    dontInstall = true;
  };
}
