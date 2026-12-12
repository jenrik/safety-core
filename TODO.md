# TODO

## Candidate cleanup

- Reassess the GH-scoped environment routes in `packages/core/src/bash/policy-environment.ts`. They are environment-capture metadata, not GH command authorization, but leave GH-specific knowledge in the generic core after the GH tooling removal. Before removing or relocating them, check consumers of the exported `policyInitialEnvironment()` and `POLICY_ENVIRONMENT_ROUTES`; preserve required environment-safety behavior, especially secret exclusion.
