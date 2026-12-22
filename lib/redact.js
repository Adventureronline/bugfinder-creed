// Defense-in-depth redaction for exported/generated report text (slice 7).
// Evidence is already masked upstream (lib/checks.js, lib/tier2.js never
// stores exposed-file contents); this pass exists so a bounty export or a
// generated narrative can never carry a raw secret value even if a future
// check forgets to mask. Redaction replaces values, never whole findings.
const PATTERNS = [
  // PEM private key blocks
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, "[redacted private key]"],
  // Authorization headers / bearer tokens
  [/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi, "$1 [redacted]"],
  // Well-known token shapes
  [/\bAKIA[0-9A-Z]{16}\b/g, "[redacted AWS access key id]"],
  [/\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, "[redacted GitHub token]"],
  [/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, "[redacted Slack token]"],
  [/\bsk-(?:live|prod)?[-_]?[A-Za-z0-9]{16,}\b/g, "[redacted API key]"],
  [/\bAIza[0-9A-Za-z_-]{20,}\b/g, "[redacted Google API key]"],
  // key=value / key: value for secret-ish names (env files, config dumps)
  [/\b([A-Za-z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|DATABASE_URL|DSN|CREDENTIAL)[A-Za-z0-9_]*\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;]+)/gi, "$1[redacted]"],
  // URL credentials and sensitive query params
  [/(\/\/)[^/@\s:]+:[^/@\s]+@/g, "$1[redacted]@"],
  [/([?&](?:token|api[_-]?key|secret|password|passwd|auth|session|access_token|refresh_token)=)[^&\s"']+/gi, "$1[redacted]"],
];

export function redactSecrets(text) {
  let out = String(text ?? "");
  for (const [re, replacement] of PATTERNS) out = out.replace(re, replacement);
  return out;
}

// True if text still contains something that looks like a raw secret value.
// Used by tests/eval as an independent check on exports.
export function containsSecretLike(text) {
  const s = String(text ?? "");
  return /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(s) ||
    /\bAKIA[0-9A-Z]{16}\b/.test(s) ||
    /\bgh[pousr]_[A-Za-z0-9]{20,}\b/.test(s) ||
    /\b(?:SECRET|PASSWORD|TOKEN|API[_-]?KEY|DATABASE_URL)[A-Za-z0-9_]*\s*[:=]\s*(?!\[redacted\])\S+/i.test(s);
}
