// Shared pattern lists for the LLM safety hook.
//
// These are the source of truth used by every harness adapter
// (Pi and OpenCode). Do not fork these lists into an adapter.

// ─── Secret files ────────────────────────────────────────────────────────────

// Filename globs treated as containing secret VALUES. Key names and file
// structure are not confidential; only the values are.
export const SECRET_PATTERNS: readonly string[] = [
  "*.env",
  "*.env.*",
  ".envrc",
  "*.pem",
  "*.key",
  "id_rsa*",
  "id_ed25519*",
  "id_dsa*",
  "id_ecdsa*",
  "*.p12",
  "*.pfx",
  "*.pkcs12",
  ".netrc",
  "credentials.json",
  "credentials.yaml",
  "credentials.yml",
  "*-credentials.json",
  "*-credentials.yaml",
  "*-credentials.yml",
  "*.credentials.json",
  "*.credentials.yaml",
  "*.credentials.yml",
  "service-account*.json",
  "service_account*.json",
  "secrets.json",
  "secrets.yaml",
  "secrets.yml",
  "*-secrets.json",
  "*-secrets.yaml",
  "*-secrets.yml",
  "*.secrets.json",
  "*.secrets.yaml",
  "*.secrets.yml",
  "*.secret.json",
  "*.secret.yaml",
  "*.secret.yml",
  "kubeconfig",
];

// Names that match SECRET_PATTERNS but are known-safe (templates/examples).
export const SECRET_EXCEPTIONS: readonly string[] = ["*.env.example", "*.env.sample", "*.env.template", "*.env.dist"];
