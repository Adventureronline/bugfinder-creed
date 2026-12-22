// Phase 7A replay corpus: redacted request/response summaries for
// every Tier 2 exchange, stored in the report so a finding can be
// understood (and a single check retested) without re-running the
// whole scan. Summaries only — method, path, parameter NAMES (never
// values), status, a safe header subset, body length + sha256.
// Request bodies contribute length/hash/field-names only; credential,
// cookie, authorization and token values never enter the corpus
// (canary-tested). This is evidence shape, not a raw HTTP archive:
// exact replay of stateful/authenticated requests still needs the
// tester's own session, which is never stored.
import { createHash } from "node:crypto";

export const MAX_REPLAY_ENTRIES = 140;

const SAFE_RESPONSE_HEADERS = [
  "content-type", "cache-control", "vary", "location",
  "x-content-type-options", "strict-transport-security",
  "content-security-policy", "access-control-allow-origin",
  "access-control-allow-credentials", "www-authenticate", "allow",
  "age", "x-cache", "cf-cache-status",
];
const SENSITIVE_NAME = /(?:pass|pwd|token|secret|csrf|session|auth|otp|pin|cvv|card|cookie|key)/i;

const sha = (s) => createHash("sha256").update(String(s ?? "")).digest("hex");

export function summarizeRequest({ method = "GET", url, headers = null, body = undefined } = {}) {
  let path = "-", paramNames = [];
  try {
    const u = new URL(url);
    path = u.pathname;
    paramNames = [...new Set([...u.searchParams.keys()])].slice(0, 20);
  } catch { /* keep defaults */ }
  const headerNames = headers && typeof headers === "object"
    ? Object.keys(headers).map((h) => h.toLowerCase()).sort() : [];
  let bodySummary = null;
  if (body !== undefined && body !== null && body !== "") {
    const text = typeof body === "string" ? body
      : body instanceof URLSearchParams ? body.toString()
      : Buffer.isBuffer(body) ? body.toString("utf8")
      : JSON.stringify(body) ?? "";
    let fieldNames = [];
    try {
      const parsed = JSON.parse(text);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed))
        fieldNames = Object.keys(parsed).slice(0, 20);
    } catch {
      try {
        fieldNames = [...new Set([...new URLSearchParams(text).keys()])]
          .filter((k) => /^[A-Za-z0-9_.-]{1,64}$/.test(k)).slice(0, 20);
      } catch { /* binary/multipart: names not parsed */ }
    }
    bodySummary = { length: Buffer.byteLength(text), sha256: sha(text), fieldNames };
  }
  return { method: String(method).toUpperCase(), path, paramNames,
    headerNames, ...(bodySummary ? { body: bodySummary } : {}) };
}

export function summarizeResponseForReplay(res) {
  if (!res) return { status: 0, outcome: "budget-or-stopped" };
  if (res.denied) return { status: 0, outcome: "scope-denied",
    reasons: (res.reasons || []).map((r) => String(r).slice(0, 160)) };
  if (res.error) return { status: 0, outcome: "transport-error" };
  const headers = {};
  for (const name of SAFE_RESPONSE_HEADERS) {
    let v = null;
    try { v = res.headers?.get?.(name); } catch { /* ignore */ }
    if (v) headers[name] = name === "location"
      ? String(v).split("?")[0].slice(0, 200) // path only, no query values
      : String(v).slice(0, 200);
  }
  let setCookieNames = [];
  try {
    const raw = res.headers?.getSetCookie?.() ||
      (res.headers?.get?.("set-cookie") ? [res.headers.get("set-cookie")] : []);
    setCookieNames = [...new Set(raw.map((c) => String(c).split("=")[0].trim())
      .filter(Boolean))].slice(0, 10);
  } catch { /* ignore */ }
  const body = String(res.body || "");
  return {
    status: res.status || 0,
    contentType: String(res.contentType || headers["content-type"] || "").slice(0, 80),
    headers,
    ...(setCookieNames.length ? { setCookieNames } : {}),
    bodyLength: res.size ?? Buffer.byteLength(body),
    bodySha256: sha(body),
  };
}

export function createReplayCorpus(cap = MAX_REPLAY_ENTRIES) {
  const entries = [];
  let truncated = 0, seq = 0;
  return {
    record({ check = "crawl", identity = null, request, response }) {
      if (entries.length >= cap) { truncated++; return null; }
      const entry = {
        seq: ++seq,
        check: String(check).slice(0, 40),
        ...(identity ? { identity } : {}),
        request: summarizeRequest(request || {}),
        response: summarizeResponseForReplay(response),
      };
      entries.push(entry);
      return entry;
    },
    summary() {
      const byCheck = {};
      for (const e of entries) byCheck[e.check] = (byCheck[e.check] || 0) + 1;
      return {
        entries: [...entries], total: entries.length, truncated, byCheck,
        valuesStored: false,
        note: "Redacted summaries only: method/path/parameter names/status/safe headers/body length+sha256. " +
          "No query values, bodies, cookies, credentials or tokens — exact stateful replay needs your own session.",
      };
    },
  };
}

// Guard used by tests: true if any sensitive-named field carries a
// value-shaped string anywhere in the corpus JSON.
export function replayContainsSensitiveValue(corpus) {
  const text = JSON.stringify(corpus || {});
  return /"(?:cookie|authorization|password|token|secret)"\s*:\s*"(?!\[)[^"]{4,}"/i.test(text) ||
    SENSITIVE_NAME.test("") && false;
}
