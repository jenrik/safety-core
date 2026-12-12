# DSL-backed read-only command policies

The Bash core no longer has native TypeScript command profiles. Permission
decisions come from loaded policies under `policies/dsl/`; commands not covered
by an allow rule remain subject to the harness permission prompt.

## Policy catalog

`generic-read-only.policy.json` permits a small set of metadata-only commands.
Strict command policies allow only reviewed command paths and options:

| Policy artifact | Executable | Reviewed command paths |
| --- | --- | --- |
| `kubernetes/strict-argocd.policy.json` | `argocd` | account, app, appset, cluster, repository, and project inspection; version |
| `containers/strict-cosign.policy.json` | `cosign` | tree, verify variants, version |
| `containers/strict-crane.policy.json` | `crane` | catalog, digest, ls, manifest, validate, version |
| `containers/strict-docker.policy.json` | `docker` | metadata and structural lists; container lists are excluded |
| `jfrog/strict-jf.policy.json`, `jfrog/strict-jfrog.policy.json` | `jf`, `jfrog` | config show, options, Artifactory search, stats, version |
| `kubernetes/strict-kubectl.policy.json` | `kubectl` | API discovery, auth checks, context metadata, explain, non-secret get, plugin list, version |
| `nix/strict-nix.policy.json` | `nix` | hash, nar ls, path/store inspection, version, why-depends |
| `nix/strict-nix-env.policy.json`, `nix/strict-nix-store.policy.json` | `nix-env`, `nix-store` | version only |
| `kubernetes/strict-oc.policy.json` | `oc` | OpenShift equivalents of the restricted kubectl policy, plus projects/whoami |
| `containers/strict-podman.policy.json`, `containers/strict-podman-compose.policy.json` | `podman`, `podman-compose` | reviewed metadata/list commands; configured-command output is excluded |
| `containers/strict-skopeo.policy.json` | `skopeo` | list-tags, manifest-digest, standalone-verify, version |
| `strict-tofu.policy.json` | `tofu` | version only |
| `strict-npm.policy.json` | `npm` | dependency/environment inspection and package search |
| `strict-pip.policy.json` | `pip` | check, freeze, inspect, list, show, version |
| `strict-uv.policy.json` | `uv` | environment, package, cache, and workspace inspection |
| `strict-yarn.policy.json` | `yarn` | package, workspace, and plugin inspection |

These policies reject unknown flags, operands, redirects, unsafe environment
bindings, and unsupported execution routes by deferring or denying according to
the policy. They are narrow command classifiers, not sandboxes for CLI plugins,
credential helpers, or subprocesses.

The GitHub API policy is `github/gh-api.policy.json`; the allowlisted pull
request policy is generated at package build time. The separate
`kubernetes/kubectl.policy.json` guard blocks `kubectl view-secret`.

## Updating strict policies

Strict command policies are checked-in DSL artifacts. Edit the policy and its
tests directly; do not add a parallel TypeScript runtime classifier.

Policy decisions apply to the exact loaded policy bytes for a session. The CLI
reports canonical sources and SHA-256 digests with `safety-core validate`.
These policies steer approval; they do not provide execution isolation.
