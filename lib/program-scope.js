// Program scope files for the self-hosted bounty runner (slice 8).
//
// A program scope file is the hunter's own record of what a bug-bounty
// program brief actually says. It is NOT proof of authorization by itself:
// the runner additionally requires an attestation in the file plus the
// --confirm and --i-have-authorization CLI flags before any active check
// runs, and it refuses outright unless automationAllowed === true.
// In-scope does not mean scanner-allowed: several well-known programs
// (e.g. marketplace, payroll and restaurant programs checked in 2026)
// list wide wildcard scope while their briefs prohibit automated
// scanning tools, and at least one restricts AI-generated testing.
// "unknown" therefore refuses, exactly like false.
import net from "node:net";
import { decideScopeCore, isSensitiveHost } from "./scope.js";

export const PROGRAM_SCOPE_VERSION = "program-scope-0.1.0";
export const RUNNER_MAX_RATE_PER_SEC = 5;
export const RUNNER_DEFAULT_RATE_PER_SEC = 2;
export const RUNNER_MAX_REQUESTS = 300;
export const RUNNER_DEFAULT_MAX_REQUESTS = 120;

// Headers the runner will never send from a scope file: credentials and
// hop-by-hop/host headers have no business in an identification block.
const FORBIDDEN_HEADERS = new Set([
  "authorization", "cookie", "host", "content-length", "connection",
  "proxy-authorization", "x-api-key", "api-key",
]);

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function validHostname(host) {
  if (!host || host.length > 253 || !host.includes(".")) return false;
  if (net.isIP(host)) return false;
  return host.split(".").every((label) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) &&
    /^[a-z]{2,}$/.test(host.split(".").pop());
}

// A scope pattern is an exact hostname ("api.example.com") or a wildcard
// ("*.example.com"). Wildcards match subdomains at any depth but never
// the apex itself — list the apex separately if the brief includes it.
export function validateHostPattern(raw) {
  if (typeof raw !== "string" || !raw.trim())
    return { ok: false, error: "pattern must be a non-empty string" };
  const pattern = raw.trim().toLowerCase().replace(/\.$/, "");
  if (/[\s/@:?#[\]\\]/.test(pattern) || pattern.includes("://"))
    return { ok: false, error: `"${raw}" must be a bare host pattern (example.com or *.example.com) — no scheme, path, port, or credentials` };
  const wildcard = pattern.startsWith("*.");
  const host = wildcard ? pattern.slice(2) : pattern;
  if (pattern.includes("*") && !wildcard)
    return { ok: false, error: `"${raw}": only a leading "*." wildcard is supported` };
  if (!validHostname(host))
    return { ok: false, error: `"${raw}" is not a valid public hostname pattern` };
  return { ok: true, pattern, wildcard, host };
}

export function matchHostPattern(pattern, host) {
  const v = validateHostPattern(pattern);
  if (!v.ok) return false;
  const h = String(host || "").toLowerCase().replace(/\.$/, "");
  if (!v.wildcard) return h === v.host;
  return h !== v.host && h.endsWith(`.${v.host}`);
}

// validateProgramScope(raw) -> { ok, errors[], warnings[], program }
// `program` is the normalized scope (defaults applied) when ok.
export function validateProgramScope(raw) {
  const errors = [];
  const warnings = [];
  if (!isPlainObject(raw))
    return { ok: false, errors: ["Program scope file must contain a JSON object."], warnings, program: null };

  const program = { version: PROGRAM_SCOPE_VERSION };

  for (const field of ["program", "platform"]) {
    if (typeof raw[field] !== "string" || !raw[field].trim())
      errors.push(`"${field}" is required (non-empty string).`);
    else program[field] = raw[field].trim();
  }
  if (raw.briefUrl != null) {
    let u = null;
    try { u = new URL(String(raw.briefUrl)); } catch { /* handled below */ }
    if (!u || !["http:", "https:"].includes(u.protocol))
      errors.push(`"briefUrl" must be an http/https URL of the program brief you read.`);
    else program.briefUrl = u.toString();
  } else {
    warnings.push("No briefUrl recorded — record the brief you read so the scope decision is auditable.");
    program.briefUrl = null;
  }

  for (const field of ["inScope", "outOfScope"]) {
    const value = raw[field] ?? (field === "outOfScope" ? [] : undefined);
    if (!Array.isArray(value)) {
      errors.push(`"${field}" must be an array of host patterns.`);
      program[field] = [];
      continue;
    }
    program[field] = [];
    for (const entry of value) {
      const v = validateHostPattern(entry);
      if (!v.ok) errors.push(`"${field}": ${v.error}.`);
      else program[field].push(v.pattern);
    }
  }
  if (Array.isArray(raw.inScope) && program.inScope.length === 0 && !errors.length)
    errors.push(`"inScope" must list at least one host pattern from the brief.`);

  if (raw.automationAllowed === true || raw.automationAllowed === false || raw.automationAllowed === "unknown")
    program.automationAllowed = raw.automationAllowed;
  else
    errors.push(`"automationAllowed" must be true, false, or "unknown" — set it only from the brief's own wording about automated tools/scanners.`);
  program.automationNotes = typeof raw.automationNotes === "string" ? raw.automationNotes.trim() : "";
  if (program.automationAllowed === true && !program.automationNotes)
    warnings.push("automationAllowed is true but automationNotes is empty — quote or summarise the brief wording that allows automated tools.");

  const rate = raw.rateLimitPerSec ?? RUNNER_DEFAULT_RATE_PER_SEC;
  if (typeof rate !== "number" || !(rate > 0) || rate > RUNNER_MAX_RATE_PER_SEC)
    errors.push(`"rateLimitPerSec" must be a number in (0, ${RUNNER_MAX_RATE_PER_SEC}] (default ${RUNNER_DEFAULT_RATE_PER_SEC}).`);
  else program.rateLimitPerSec = rate;

  const maxRequests = raw.maxRequests ?? RUNNER_DEFAULT_MAX_REQUESTS;
  if (!Number.isInteger(maxRequests) || maxRequests < 1 || maxRequests > RUNNER_MAX_REQUESTS)
    errors.push(`"maxRequests" must be an integer in [1, ${RUNNER_MAX_REQUESTS}] (default ${RUNNER_DEFAULT_MAX_REQUESTS}).`);
  else program.maxRequests = maxRequests;

  program.identification = { userAgentSuffix: "", headers: {} };
  if (raw.identification != null) {
    if (!isPlainObject(raw.identification)) {
      errors.push(`"identification" must be an object { userAgentSuffix, headers }.`);
    } else {
      const suffix = raw.identification.userAgentSuffix ?? "";
      if (typeof suffix !== "string" || /[\r\n]/.test(suffix) || suffix.length > 200)
        errors.push(`"identification.userAgentSuffix" must be a string without newlines (max 200 chars).`);
      else program.identification.userAgentSuffix = suffix.trim();
      const headers = raw.identification.headers ?? {};
      if (!isPlainObject(headers)) {
        errors.push(`"identification.headers" must be an object of header name -> value.`);
      } else {
        for (const [name, value] of Object.entries(headers)) {
          if (!/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(name))
            errors.push(`Identification header name "${name}" is invalid.`);
          else if (FORBIDDEN_HEADERS.has(name.toLowerCase()))
            errors.push(`Identification header "${name}" is forbidden (credentials/host headers are never sent from a scope file).`);
          else if (typeof value !== "string" || /[\r\n]/.test(value) || value.length > 500)
            errors.push(`Identification header "${name}" must be a string without newlines (max 500 chars).`);
          else program.identification.headers[name] = value;
        }
      }
    }
  }

  program.attestation = null;
  if (raw.attestation != null) {
    if (!isPlainObject(raw.attestation)) {
      errors.push(`"attestation" must be an object { confirmedBy, date, statement }.`);
    } else {
      const a = {
        confirmedBy: typeof raw.attestation.confirmedBy === "string" ? raw.attestation.confirmedBy.trim() : "",
        date: typeof raw.attestation.date === "string" ? raw.attestation.date.trim() : "",
        statement: typeof raw.attestation.statement === "string" ? raw.attestation.statement.trim() : "",
      };
      program.attestation = a; // completeness is attestationGate's job (runner)
    }
  }

  return { ok: errors.length === 0, errors, warnings, program: errors.length ? null : program };
}

// Attestation gate: a named human, a date, and a statement — with no
// REPLACE placeholders left. This records the hunter's claim; it does not
// manufacture authorization.
export function attestationGate(program) {
  const reasons = [];
  const a = program?.attestation;
  if (!a) return { ok: false, reasons: ["No attestation in the program scope file. Add attestation { confirmedBy, date, statement } recording who read the brief and confirmed authorization."] };
  if (!a.confirmedBy || /REPLACE/i.test(a.confirmedBy))
    reasons.push("attestation.confirmedBy is missing or still a REPLACE placeholder.");
  if (!a.date || Number.isNaN(Date.parse(a.date)) || /REPLACE/i.test(a.date))
    reasons.push("attestation.date is missing, unparseable, or still a REPLACE placeholder.");
  else if (Date.parse(a.date) > Date.now() + 86400_000)
    reasons.push("attestation.date is in the future.");
  if (!a.statement || a.statement.length < 20 || /REPLACE/i.test(a.statement))
    reasons.push("attestation.statement must state (20+ chars, no REPLACE placeholder) that you read the brief, the target is in scope, and automated testing is allowed.");
  return { ok: reasons.length === 0, reasons };
}

// Automation gate: only an explicit true (from the brief) passes.
// false and "unknown" both refuse — in-scope is not scanner-allowed.
export function automationGate(program) {
  if (program?.automationAllowed === true) return { ok: true, reasons: [] };
  const state = program?.automationAllowed === false ? "prohibits" : "does not clearly allow";
  return {
    ok: false,
    reasons: [
      `Refusing active checks: this program's brief ${state} automated scanning ` +
      `(automationAllowed=${JSON.stringify(program?.automationAllowed ?? "unknown")}). ` +
      `In-scope does not mean scanner-allowed — wide wildcard scope routinely coexists with ` +
      `"automated scanning is strictly prohibited" briefs. Read the brief's automation/tooling ` +
      `rules; only set automationAllowed to true when the brief itself allows automated tools, ` +
      `and record the wording in automationNotes.`,
    ],
  };
}

// Program-scope decision for one URL. All hosted scope rules still apply
// (scheme, ports, credentials, private/internal/encoded hosts, sensitive
// TLDs, denylisted paths); only the authorization source changes from
// ownership verification to program in/out-of-scope patterns. Out-of-scope
// patterns win over in-scope matches.
export function decideProgramScope(rawUrl, program) {
  return decideScopeCore(rawUrl, (host) => {
    const out = (program?.outOfScope || []).filter((p) => matchHostPattern(p, host));
    if (out.length)
      return { reasons: [`Host ${host} matches out-of-scope pattern(s) ${out.join(", ")} in the program scope file. Out-of-scope wins over in-scope.`] };
    const inside = (program?.inScope || []).filter((p) => matchHostPattern(p, host));
    if (!inside.length)
      return { reasons: [`Host ${host} does not match any in-scope pattern (${(program?.inScope || []).join(", ") || "none"}) in the program scope file.`] };
    return {
      reasons: [],
      allowedReason: `Host ${host} matches in-scope pattern ${inside[0]} of program "${program.program}" and no out-of-scope pattern; scheme, port and path pass scope policy.`,
    };
  });
}

export { isSensitiveHost };
