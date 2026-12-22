// Test-account auth headers (Phase 2B): parsing + validation for the
// two user-supplied header sets (Account A / Account B) used by the
// IDOR differential and optionally GraphQL introspection.
//
// Credential contract (hard): these values are memory-only for the
// duration of one run. They are never persisted, logged, audited, or
// included in any report — reports carry header *names* only. Callers
// must not store the parsed object anywhere durable. Pure +
// browser-safe so UI and runner share one validator.
const FORBIDDEN = new Set([
  "host", "content-length", "content-type", "connection", "transfer-encoding",
  "user-agent", "origin", "referer", "accept-encoding",
]);
const NAME_RE = /^[a-z][a-z0-9-]{0,63}$/;
export const MAX_AUTH_HEADERS = 5;
export const MAX_AUTH_VALUE_LENGTH = 4096;

// Accepts: null/undefined -> {}; an object {name: value}; or a string of
// "Name: value" lines (one per line). Returns { ok, headers, names, error? }.
// Error messages never echo values.
export function parseAuthHeaders(input) {
  if (input === null || input === undefined || input === "")
    return { ok: true, headers: {}, names: [] };
  let pairs = [];
  if (typeof input === "string") {
    for (const line of input.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const idx = trimmed.indexOf(":");
      if (idx <= 0) return { ok: false, headers: {}, names: [], error: "Auth header line must look like \"Name: value\"." };
      pairs.push([trimmed.slice(0, idx).trim(), trimmed.slice(idx + 1).trim()]);
    }
  } else if (typeof input === "object" && !Array.isArray(input)) {
    pairs = Object.entries(input);
  } else {
    return { ok: false, headers: {}, names: [], error: "Auth headers must be an object or \"Name: value\" lines." };
  }
  if (pairs.length > MAX_AUTH_HEADERS)
    return { ok: false, headers: {}, names: [], error: `At most ${MAX_AUTH_HEADERS} auth headers per account.` };
  const headers = {};
  for (const [rawName, rawValue] of pairs) {
    const name = String(rawName).toLowerCase().trim();
    const value = String(rawValue ?? "");
    if (!NAME_RE.test(name))
      return { ok: false, headers: {}, names: [], error: `Invalid auth header name: "${name.slice(0, 40)}".` };
    if (FORBIDDEN.has(name))
      return { ok: false, headers: {}, names: [], error: `Auth header "${name}" is not allowed (transport/identification headers are set by the engine).` };
    if (!(name === "cookie" || name === "authorization" || name.startsWith("x-")))
      return { ok: false, headers: {}, names: [], error: `Auth header "${name}" is not allowed; use cookie, authorization, or an x-* header.` };
    if (!value || value.length > MAX_AUTH_VALUE_LENGTH || /[\r\n]/.test(value))
      return { ok: false, headers: {}, names: [], error: `Auth header "${name}" has an empty, over-long, or multi-line value.` };
    headers[name] = value;
  }
  return { ok: true, headers, names: Object.keys(headers).sort() };
}

export function authHeaderNames(headers) {
  return Object.keys(headers || {}).sort();
}
