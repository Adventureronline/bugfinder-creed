// Curated Nuclei adapter for the self-hosted runner (slice 8).
//
// Nuclei never runs in the hosted app. Locally it runs only when ALL of:
// the hunter passes --nuclei, a `nuclei` binary is already installed
// (we never download it or templates), and the program scope file says
// automationAllowed === true (enforced by the runner gates before this
// module is invoked). Template selection is allowlist-only by tag, with
// intrusive categories explicitly excluded, severity capped, rate and
// concurrency capped, interactsh/out-of-band disabled, no retries.
// Results are CANDIDATE findings, never confirmed: a template match is a
// lead for manual verification, not proof.
import { finding } from "./checks.js";
import { redactSecrets } from "./redact.js";

export const NUCLEI_ALLOWED_TAGS = ["misconfig", "exposure", "cve"];
export const NUCLEI_EXCLUDED_TAGS = [
  "dos", "fuzz", "fuzzing", "bruteforce", "brute-force", "intrusive",
  "default-login", "headless", "code", "rce", "sqli", "xss", "lfi",
  "ssrf", "oast", "interactsh", "auth-bypass", "file-upload",
];
// Severity cap: critical templates are disproportionately exploitation
// checks; the runner is a proof/triage tool, so cap at high.
export const NUCLEI_ALLOWED_SEVERITIES = ["info", "low", "medium", "high"];
export const NUCLEI_MAX_CONCURRENCY = 5;
export const NUCLEI_TIMEOUT_SEC = 10;

// buildNucleiCommand({ target, rateLimitPerSec, identification })
// -> argv array (execFile, never a shell string).
export function buildNucleiCommand({ target, rateLimitPerSec = 2, identification = {} } = {}) {
  const rate = Math.max(1, Math.min(5, Math.floor(rateLimitPerSec) || 1));
  const argv = [
    "nuclei",
    "-target", String(target),
    "-tags", NUCLEI_ALLOWED_TAGS.join(","),
    "-exclude-tags", NUCLEI_EXCLUDED_TAGS.join(","),
    "-severity", NUCLEI_ALLOWED_SEVERITIES.join(","),
    "-rate-limit", String(rate),
    "-concurrency", String(NUCLEI_MAX_CONCURRENCY),
    "-bulk-size", String(NUCLEI_MAX_CONCURRENCY),
    "-timeout", String(NUCLEI_TIMEOUT_SEC),
    "-retries", "0",
    "-no-interactsh",
    "-disable-update-check",
    "-silent",
    "-jsonl",
  ];
  const headers = { ...(identification.headers || {}) };
  if (identification.userAgent)
    headers["User-Agent"] = identification.userAgent;
  for (const [name, value] of Object.entries(headers))
    argv.push("-H", `${name}: ${value}`);
  return argv;
}

const SEVERITY_MAP = { critical: "high", high: "high", medium: "medium", low: "low", info: "info", unknown: "info" };

// Parse nuclei -jsonl output into candidate findings. Malformed lines are
// counted and skipped; evidence is redacted and truncated; matched-at URLs
// outside the target host are dropped (defence in depth — templates should
// not wander, and if one did, we do not report off-scope results).
export function parseNucleiJsonl(text, { targetHost = null } = {}) {
  const findings = [];
  let malformed = 0, offScope = 0;
  for (const line of String(text || "").split("\n")) {
    if (!line.trim()) continue;
    let row;
    try { row = JSON.parse(line); } catch { malformed++; continue; }
    const info = row.info || {};
    const templateId = String(row["template-id"] || row.templateID || "unknown-template");
    const matchedAt = String(row["matched-at"] || row.matched || row.host || "");
    let host = null;
    try { host = new URL(matchedAt).hostname.toLowerCase(); } catch { /* keep null */ }
    if (targetHost && host && host !== targetHost.toLowerCase()) { offScope++; continue; }
    const severity = SEVERITY_MAP[String(info.severity || "unknown").toLowerCase()] || "info";
    const cweRaw = info.classification?.["cwe-id"];
    const cwe = Array.isArray(cweRaw) ? cweRaw[0] : cweRaw;
    const name = redactSecrets(String(info.name || templateId)).slice(0, 160);
    findings.push(finding({
      checkId: `nuclei.${templateId}`,
      title: `Nuclei template match: ${name}`,
      cwe: cwe ? String(cwe).toUpperCase() : "CWE-200",
      severity,
      confidence: "candidate", // never confirmed from a template match alone
      url: matchedAt || `https://${targetHost || "unknown"}/`,
      evidence: redactSecrets(
        `Curated Nuclei template "${templateId}" matched at ${matchedAt || "(no URL recorded)"} ` +
        `(template severity ${info.severity || "unknown"}, capped to ${severity} in this report). ` +
        `Template matches are leads, not proof — manually verify within program rules before reporting.`).slice(0, 600),
      impact: redactSecrets(String(info.description || "See template description; impact unconfirmed until manually verified.")).slice(0, 400),
      remediation: redactSecrets(String(info.remediation || "Verify manually, then apply the vendor/template remediation guidance.")).slice(0, 400),
      references: (info.reference || []).slice(0, 3).map((r) => redactSecrets(String(r)).slice(0, 200)),
      bountyEligibility: "eligible-if-confirmed",
    }));
  }
  return { findings, malformed, offScope };
}
