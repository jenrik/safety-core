# `safety-core`

`safety-core` is an agent-steering tool that helps reduce permission prompts for the human operator.

The goal is to identify safe, read-only commands and automatically approve a Bash tool call only when enabled policies prove every reachable modeled execution safe. It also features explicit blocking to prevent access to sensitive files and data, and to steer the agent toward safer tools.

`safety-core` is not meant to be a strong security boundary. If you need security guarantees, use mechanisms such as sandboxing and least-privilege credentials.

## How is `safety-core` different?

Unlike prefix- or regex-based matching, `safety-core` parses Bash and performs a bounded, stateful symbolic analysis of the commands that may execute. It tracks shell state, known and unknown values, branches, functions, wrappers, and nested invocations without executing them. A command is automatically approved only when the enabled policies can prove every reachable modeled execution safe; uncertain or unsupported behavior is deferred or blocked.

Prefix- and regex-based solutions often become brittle when dealing with argument ordering. For example, `kubectl` accepts the `-n <namespace>` argument in multiple positions, and the selected namespace can materially affect an approval or denial decision.

## Install and configure

The authoritative global configuration is JSON at
`$SAFETY_CORE_CONFIG_HOME/safety-core/config.json`, or
`$XDG_CONFIG_HOME/safety-core/config.json`, or
`$HOME/.config/safety-core/config.json`. The selected environment variable must
be an absolute path. `safety-core validate --config /path/to/config.json` selects
that configuration file directly, overriding the environment lookup. The flag
also accepts `--config=/path/to/config.json` and may appear before or after the
subcommand. `--project-config /path/to/project/.safety-core/config.json`
explicitly selects a project manifest and composes its declarative policies
with the global configuration. `safety-core validate` prints the canonical
source path and SHA-256 digest selected for the current directory; use it
before enabling a policy. `safety-core explain --json '<command>'` reports the
exact modeled events and decisions for local diagnosis. Policy evaluation is
hermetic: `explain` does not read the ambient environment, so pass values with
`--env-var NAME=VALUE` (repeatable), or add `--inherit-env` to reproduce the
live adapter environment before `--env-var` overrides. `--cwd /path` selects the
directory used for relative path resolution and project-policy discovery, and
`--env-mode filtered` treats names you did not supply as unknown instead of
proven unset. Use `--` before a source string that begins with `-`.
`safety-core policy validate /path/to/source.policy.json` validates a standalone
declarative policy's schema, requires every declared state to be reachable
from its start state, and rejects a permission policy that has no reachable
`allow` or `deny` decision.

```json
{
  "version": 1,
  "policies": ["/absolute/path/read-only.policy.json"],
  "projectPolicies": { "mode": "disabled" },
  "bashAnalysis": {
    "maxFunctionDepth": 128,
    "maxNestedScriptDepth": 64,
    "maxSteps": 7500,
    "maxWorkItems": 10000
  }
}
```

Adapter settings live in their own files beside `config.json`. The Pi adapter
reads `pi.json` from the same directory:

```json
{ "autoApprove": false, "showFullCommand": true }
```

A missing file selects the defaults; a malformed one fails the Pi session
instead of silently changing safety behavior.

Global sources may be trusted frozen `.policy.mjs` code or declarative
`.policy.json` files. Project sources are declarative `.policy.json` only. Use
`projectPolicies.mode: "all"` only when each discovered project policy is
trusted; `"allowlisted"` requires canonical absolute roots in `allowedRoots`.
Project permissions can expand global permission coverage, but a global guard
denial remains dominant.

With the Home Manager module, a global `policySources` entry may also be a
`.policy.ts` file. Nix bundles it into a frozen `.policy.mjs` artifact; direct
runtime configuration still references `.policy.mjs` or `.policy.json`.
TypeScript policies are trusted executable code, and project policies remain
JSON-only.

## Policy tests

Run the repository's TypeScript test files with Node 22 and `tsx` using
`node --import tsx/esm --test '**/{test,test/**/*,test-*,*[.-_]test}.ts'`.

Put a Node test beside its policy using the `<policy>.test.ts` name. Run it
directly with `node --import tsx/esm --test <policy>.test.ts`, or use
`safety-core test <policy>.test.ts`. The CLI runner enables the matching
`<policy>.json` or `<policy>.mjs` source automatically. Tests may select an
authoritative config and add supporting global sources without repeating the
policy under test. The suite provides deterministic property cases and a small
seeded random generator:

```ts
import { expect } from "expect";
import { policyTestForFile } from "@safety-core/core/testing";

const policyTest = policyTestForFile(import.meta.url);

policyTest.test("allows the intended command", { enabledPolicies: ["base.policy.json"] }, ({ evaluate }) => {
  expect(evaluate("tool inspect").decision).toBe("allow");
});

policyTest.property("accepts argument orderings", { cases: 1_024, seed: 1 }, ({ random, evaluate }) => {
  const args = random.shuffle(["--output=json", "--namespace=review", "get", "pods"]);
  expect(evaluate(`kubectl ${args.join(" ")}`).decision).toBe("allow");
});
```

`policyTestForFile()` supports both Node and Bun test discovery. With the
standalone Nix CLI, the suite is additionally exposed as the `policyTest`
global by the runner. `config` resolves relative to the test file and loads its
configured policies; `enabledPolicies` adds only the additional sources for
that individual case.

## OpenCode V2 E2E tests

`bun run test:e2e:opencode-v2` builds the packaged V2 plugin, launches an
isolated OpenCode V2 instance through `opencode-drive`, and uses a deterministic
simulated model. It covers:

- protected `credentials.json` reads, which must return a policy rejection
  without exposing file contents;
- judge provider/model selection: Anthropic has precedence when both providers
  are configured, otherwise OpenAI is selected, using a local deterministic
  judge endpoint;
- policy-deferred shell calls, which must trigger a one-time permission prompt
  even though Drive's native permissions default to allow; and
- a live project-policy update followed by the registered
  `safety-core.policy.reload` command, which must change the next shell call
  from automatically allowed to prompting.

The runner never contacts an external LLM provider. It clears optional judge
credentials in every non-judge scenario, and the judge-selection scenario uses
an in-process loopback HTTP server with deterministic responses.

The runner defaults to `opencode2`; set `SAFETY_CORE_OPENCODE_V2_COMMAND` to an
alternate V2 executable when testing another build.

The Home Manager module exposes these fields under
`programs.safetyCorePermissions`, plus `completePolicySources` and `installCli`.
Pi additionally exposes `autoApprove`, `showFullCommand`, and `judgeModel`.
`completePolicySources` references
the packaged complete DSL source set. The flake packages the CLI, core/parser
assets, DSL source directory, and OpenCode V2 and Pi adapter artifacts.
OpenCode support targets the native V2 plugin API only.

OpenCode and Pi load one runtime when their plugin/extension starts. Their
human-controlled TUI actions can replace that runtime with the latest valid
policies from disk without restarting: select `Reload policies from disk` in
Pi's `/safety-core` settings, or select OpenCode's `Reload safety policies`
command. Neither action is registered as an agent tool; a failed reload
retains the active policy runtime.

Pi exposes `/safety-core` in TUI mode. Its `Auto-approve deferred commands`
setting skips only the one-time confirmation for policy `defer` outcomes; it
never bypasses deterministic policy denials, startup/evaluation failures,
secret-path blocks, or a judge denial. The setting and the selected judge model
follow the active Pi session branch. Global Pi defaults come from `pi.json`
next to the shared configuration (written here by the matching Home Manager
options).

The shared core decides at initialization whether a process owns the prompt
endpoint (server) or forwards to the one it inherited (client), based on
`SAFETY_CORE_PROMPT_SOCKET`. Harnesses that can show permission dialogs pass a
prompt callback and may become the root; harnesses without dialogs, such as
OpenCode, disable the server so they never claim the endpoint. When Pi starts as
the root harness, it creates a private Unix-domain prompt socket and exports its
location as `SAFETY_CORE_PROMPT_SOCKET`. Nested Pi and OpenCode processes inherit
that variable. Their policy-deferred Bash prompts are shown in the root Pi TUI;
if the root endpoint is unavailable, the nested harness keeps its native
permission behavior. The socket uses a
4-byte big-endian frame length, a protobuf version handshake, and versioned
protobuf request/response messages. Regenerate its checked-in TypeScript
schemas with `bun run generate:prompt-proto` from the Nix development shell.

See [policy authoring](./docs/policy-authoring.md),
[read-only DSL policies](./docs/read-only-command-profiles.md), and
[executable identity limitations](./docs/executable-identity-limitations.md).
Native Node installation forms for the supported harness adapters are documented
in [native adapter packages](./docs/native-node-adapter-packages.md); policy
sources remain distributed through Nix configuration.
