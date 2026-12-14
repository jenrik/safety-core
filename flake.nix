{
  description = "Shared TS safety-policy core for Pi and OpenCode coding-agent hooks";

  inputs.nixpkgs.url = "github:nixos/nixpkgs?ref=nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      lib = nixpkgs.lib;
      forAllSystems = lib.genAttrs [
        "x86_64-linux"
        "aarch64-linux"
      ];
      pkgsFor =
        system:
        import nixpkgs {
          inherit system;
          config.allowUnfreePredicate = pkg: lib.getName pkg == "webstorm";
        };
      scFor = system: (pkgsFor system).callPackage ./package.nix { };
      mkDevelopmentCli =
        pkgs:
        pkgs.writeShellApplication {
          name = "safety-core";
          runtimeInputs = [ pkgs.bun ];
          text = ''
            if [ -z "''${SAFETY_CORE_DEV_ROOT:-}" ]; then
              echo "SAFETY_CORE_DEV_ROOT must point to the safety-core checkout" >&2
              exit 1
            fi
            exec bun "$SAFETY_CORE_DEV_ROOT/packages/core/src/cli.ts" "$@"
          '';
        };
    in
    {
      packages = forAllSystems (
        system:
        let
          sc = scFor system;
        in
        {
          inherit (sc)
            piExtensionDir
            opencodeV2Plugin
            safetyCoreCli
            core
            policySources
            npmDeps
            ;
          default = sc.core;
        }
      );

      checks = forAllSystems (
        system:
        let
          pkgs = pkgsFor system;
          sc = scFor system;
        in
        {
          dsl-policies-complete =
            pkgs.runCommand "safety-core-dsl-policies-complete-check"
              {
                buildInputs = [
                  pkgs.coreutils
                  pkgs.diffutils
                  pkgs.findutils
                ];
              }
              ''
                set -e
                for path in ${lib.concatStringsSep " " sc.dslPolicies.all}; do
                  echo "$path"
                done > "$TMPDIR/registered"
                find ${sc.policySources} -name '*.policy.json' | LC_ALL=C sort > "$TMPDIR/packaged"
                LC_ALL=C sort -o "$TMPDIR/registered" "$TMPDIR/registered"
                diff -u "$TMPDIR/registered" "$TMPDIR/packaged"
                touch $out
              '';
          typescript-code-policy =
            let
              source = builtins.toFile "typescript.policy.ts" ''
                interface Event {
                  readonly kind: string;
                }

                const policy = Object.freeze({
                  apiVersion: 1 as const,
                  layer: "guard" as const,
                  select: Object.freeze([]),
                  evaluate: (event: Event) =>
                    event.kind === "blocked"
                      ? Object.freeze({
                          kind: "deny" as const,
                          reason: Object.freeze([{ kind: "literal" as const, value: "blocked by TypeScript policy" }]),
                        })
                      : Object.freeze({ kind: "ignore" as const }),
                });

                export default policy;
              '';
              policy = sc.mkCodePolicySource source;
              policyConfig =
                (lib.evalModules {
                  modules = [
                    ./nix/permissions.nix
                    (
                      { lib, ... }:
                      {
                        options.home.packages = lib.mkOption {
                          type = lib.types.listOf lib.types.package;
                          default = [ ];
                        };
                        options.xdg.configFile = lib.mkOption {
                          type = lib.types.attrsOf (
                            lib.types.submodule {
                              options.text = lib.mkOption {
                                type = lib.types.nullOr lib.types.str;
                                default = null;
                              };
                            }
                          );
                          default = { };
                        };
                        config.programs.safetyCorePermissions.policySources = [ source ];
                      }
                    )
                  ];
                  specialArgs.pkgs = pkgs // {
                    safety-core = sc;
                  };
                }).config.xdg.configFile."safety-core/config.json".text;
              defaultCodePolicy = "${sc.codePolicies.githubHttp}/github-http.policy.mjs";
            in
            assert
              lib.hasInfix (builtins.unsafeDiscardStringContext policy) policyConfig
              && lib.hasInfix (builtins.unsafeDiscardStringContext defaultCodePolicy) policyConfig;
            pkgs.runCommand "safety-core-typescript-code-policy-check"
              { nativeBuildInputs = [ pkgs.nodejs_22 ]; }
              ''
                set -e
                test -f ${policy}
                test -f ${defaultCodePolicy}
                node --input-type=module -e '
                  const policy = (await import(process.argv[1])).default;
                  if (!Object.isFrozen(policy) || policy.apiVersion !== 1 || policy.layer !== "guard") process.exit(1);
                  for (let seed = 0; seed < 1024; seed++) {
                    const decision = policy.evaluate({ kind: seed % 2 === 0 ? "blocked" : "other" });
                    if (seed % 2 === 0 && (decision.kind !== "deny" || decision.reason[0].value !== "blocked by TypeScript policy")) process.exit(1);
                    if (seed % 2 !== 0 && decision.kind !== "ignore") process.exit(1);
                  }
                ' ${policy}
                touch $out
              '';
          devshell-cli =
            let
              developmentCli = mkDevelopmentCli pkgs;
            in
            pkgs.runCommand "safety-core-devshell-cli-check" { } ''
              set -e
              mkdir -p source/packages/core/src
              printf '%s\n' 'console.log("first " + process.argv.slice(2).join(" "))' > source/packages/core/src/cli.ts
              SAFETY_CORE_DEV_ROOT="$PWD/source" ${developmentCli}/bin/safety-core argument > first
              grep -Fx 'first argument' first
              printf '%s\n' 'console.log("latest " + process.argv.slice(2).join(" "))' > source/packages/core/src/cli.ts
              SAFETY_CORE_DEV_ROOT="$PWD/source" ${developmentCli}/bin/safety-core argument > latest
              grep -Fx 'latest argument' latest
              touch $out
            '';
        }
      );

      # Build against this flake's locked Nixpkgs rather than the consuming
      # configuration's package set, which pins the tree-sitter CLI used to
      # generate the bundled grammar while preserving the package-set API.
      overlays.default = final: _prev: {
        safety-core = scFor final.stdenv.hostPlatform.system;
      };
      homeManagerModules.default = import ./nix/permissions.nix;
      devShells = forAllSystems (
        system:
        let
          pkgs = pkgsFor system;
          defaultDevShell = pkgs.mkShell {
            packages = [
              pkgs.bun
              pkgs.nodejs_22
              pkgs.protobuf
              pkgs.python3
              pkgs.pre-commit
              pkgs.tea
              pkgs.nixfmt
              pkgs.markdownlint-cli
              pkgs.ruff
              (mkDevelopmentCli pkgs)
            ];
            shellHook = ''
              export SAFETY_CORE_DEV_ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
              export PATH="$SAFETY_CORE_DEV_ROOT/node_modules/.bin:$PATH"
              if [ -d .git ] && command -v pre-commit >/dev/null 2>&1; then
                pre-commit install >/dev/null
              fi
            '';
          };
        in
        {
          default = defaultDevShell;
          webstorm = pkgs.mkShell {
            inputsFrom = [ defaultDevShell ];
            packages = [ pkgs.webstorm ];
          };
        }
      );
    };
}
