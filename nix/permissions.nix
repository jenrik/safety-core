{
  config,
  lib,
  pkgs,
  ...
}:
with lib;
let
  cfg = config.programs.safetyCorePermissions;
  safetyCore = pkgs.safety-core or (pkgs.callPackage ../package.nix { });
  policyArtifacts = import ./dsl-policies.nix {
    inherit lib;
    inherit (pkgs) stdenv;
  };
  completeSources = policyArtifacts.dslPolicies.all;
  prSource = safetyCore.mkGhPrCreateDslPolicy {
    allowedRepositories = cfg.prCreate.allowedRepositories;
    allowedOrganizations = cfg.prCreate.allowedOrganizations;
  };
  compilePolicySource =
    source:
    if hasSuffix ".policy.ts" (toString source) then safetyCore.mkCodePolicySource source else source;
  sources = [
    "${safetyCore.codePolicies.githubHttp}/github-http.policy.mjs"
  ]
  ++ map compilePolicySource cfg.policySources
  ++ (if cfg.completePolicySources then completeSources else [ ])
  ++ optional cfg.prCreate.enable prSource;
in
{
  options.programs.safetyCorePermissions = {
    policySources = mkOption {
      type = types.listOf types.path;
      default = [ ];
      description = "Global policy sources; .policy.ts files are bundled into .policy.mjs at build time.";
    };
    completePolicySources = mkEnableOption "the complete packaged DSL policy source set";
    installCli = mkEnableOption "install the packaged safety-core CLI";
    prCreate = {
      enable = mkEnableOption "generate and add a repository-scoped gh pr create DSL policy source";
      allowedRepositories = mkOption {
        type = types.listOf types.str;
        default = [ ];
      };
      allowedOrganizations = mkOption {
        type = types.listOf types.str;
        default = [ ];
      };
    };
    projectPolicies = {
      mode = mkOption {
        type = types.enum [
          "disabled"
          "allowlisted"
          "all"
        ];
        default = "disabled";
      };
      allowedRoots = mkOption {
        type = types.listOf types.path;
        default = [ ];
      };
    };
    bashAnalysis = {
      maxFunctionDepth = mkOption {
        type = types.addCheck types.ints.positive (value: value <= 9007199254740991);
        default = 128;
      };
      maxNestedScriptDepth = mkOption {
        type = types.addCheck types.ints.positive (value: value <= 9007199254740991);
        default = 64;
      };
      maxSteps = mkOption {
        type = types.addCheck types.ints.positive (value: value <= 9007199254740991);
        default = 7500;
      };
      maxWorkItems = mkOption {
        type = types.addCheck types.ints.positive (value: value <= 9007199254740991);
        default = 10000;
      };
    };
    pi = {
      autoApprove = mkEnableOption "automatically approve policy-deferred Pi Bash calls";
      showFullCommand = mkOption {
        type = types.bool;
        default = true;
        description = "Show the full Bash command in the Pi one-time permission prompt.";
      };
      judgeModel = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Pi provider/model key used by the secret-command judge, such as anthropic/claude-haiku.";
      };
    };
  };

  config = {
    home.packages = optional cfg.installCli safetyCore.safetyCoreCli;
    xdg.configFile."safety-core/config.json".text = builtins.toJSON {
      version = 1;
      policies = map toString sources;
      projectPolicies =
        if cfg.projectPolicies.mode == "allowlisted" then
          {
            mode = "allowlisted";
            allowedRoots = map toString cfg.projectPolicies.allowedRoots;
          }
        else
          { mode = cfg.projectPolicies.mode; };
      bashAnalysis = cfg.bashAnalysis;
    };
    # Pi adapter settings are a separate file owned by the Pi adapter, next to
    # the shared policy configuration.
    xdg.configFile."safety-core/pi.json".text = builtins.toJSON (
      {
        autoApprove = cfg.pi.autoApprove;
        showFullCommand = cfg.pi.showFullCommand;
      }
      // optionalAttrs (cfg.pi.judgeModel != null) {
        judgeModel = cfg.pi.judgeModel;
      }
    );
  };
}
