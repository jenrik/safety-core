// Canonical operator-facing messages used by every harness adapter.

export const SECRET_BLOCK_MESSAGE = `Blocked by secrets-policy safety hook.

This file appears to contain secret values. Reading it would put those values into the conversation.

Allowed alternatives (do not reveal values):
  ls / test -f / stat                          existence
  wc -l                                        line count
  file FILE                                    file type
  grep -E '^[A-Z_]+=' FILE | cut -d= -f1       env var names only
  grep -c '<key-name>' FILE                    presence of a key

Structure (key names) is not confidential; values are.
To create or update: use shell redirection (>, >>) — never re-read to verify; use grep on key names or wc -l instead.

If this file is a placeholder/template (e.g. *.env.example), the hook would have allowed it. If you believe this is a false positive, consider renaming the file.`;

export function buildSecretBlockMessage(reason: string): string {
  return `BLOCKED by secrets-policy safety hook: ${reason}\n\n${SECRET_BLOCK_MESSAGE}`;
}
