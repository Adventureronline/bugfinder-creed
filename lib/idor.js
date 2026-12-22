// Two-account IDOR differential (Phase 2B).
//
// Method: the user supplies one object URL owned by test Account A and
// one owned by test Account B (their own accounts on a verified host /
// in-scope program target). The engine GETs each object as its owner,
// as the *other* account, and unauthenticated — 6 requests per pair,
// GET only, scope-checked per request. Response bodies are compared
// in memory only; what is stored is status + size + sha256 hash +
// JSON top-level key *names*. Body content (which may be another
// user's data if the bug exists) is never persisted or reported.
import { createHash } from "node:crypto";

export const MAX_IDOR_OBJECTS = 10;

const ID_SEGMENT = /^(?:\d{1,18}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i;

// Object ids present in a URL: numeric/UUID path segments and id-like
// query params. Used to sanity-check that A/B URLs name different
// objects of (presumably) the same type.
export function extractObjectIds(rawUrl) {
  let url;
  try { url = new URL(rawUrl); } catch { return []; }
  const ids = [];
  for (const segment of url.pathname.split("/"))
    if (ID_SEGMENT.test(segment)) ids.push({ where: "path", value: segment });
  for (const [k, v] of url.searchParams)
    if (/(?:^id$|_id$|Id$)/.test(k) && ID_SEGMENT.test(v)) ids.push({ where: `query:${k}`, value: v });
  return ids;
}

export function validateIdorPair(aUrl, bUrl) {
  let a, b;
  try { a = new URL(aUrl); b = new URL(bUrl); }
  catch { return { ok: false, error: "IDOR object URLs must be valid URLs." }; }
  if (a.hostname !== b.hostname)
    return { ok: false, error: "IDOR object URLs must be on the same host." };
  if (a.toString() === b.toString())
    return { ok: false, error: "IDOR object URLs are identical; supply one object per account." };
  const aIds = extractObjectIds(aUrl).map((x) => x.value);
  const bIds = extractObjectIds(bUrl).map((x) => x.value);
  if (!aIds.length || !bIds.length)
    return { ok: false, error: "IDOR object URLs must contain a numeric or UUID object id (path segment or id query param)." };
  if (aIds.some((id) => bIds.includes(id)))
    return { ok: false, error: "IDOR object URLs share the same object id; each account must own a different object." };
  return { ok: true, aIds, bIds };
}

// Hash-only response summary — the only thing ever stored/reported.
export function summarizeResponse(res) {
  if (!res || res.denied || res.error)
    return { status: 0, size: 0, sha256: null, jsonKeys: null, error: true };
  const body = String(res.body || "");
  let jsonKeys = null;
  try {
    const parsed = JSON.parse(body);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed))
      jsonKeys = Object.keys(parsed).slice(0, 20);
  } catch { /* not JSON */ }
  return {
    status: res.status,
    size: res.size ?? Buffer.byteLength(body),
    sha256: createHash("sha256").update(body).digest("hex"),
    jsonKeys,
  };
}

// Token-set Jaccard similarity (digits normalised), same approach as
// the SQLi differential: counters/timestamps/ids don't fake divergence.
export function bodySimilarity(a, b) {
  const tok = (s) => new Set(String(s || "").toLowerCase().replace(/\d+/g, "#")
    .split(/[^a-z#]+/).filter((t) => t.length > 2));
  const A = tok(a), B = tok(b);
  if (!A.size && !B.size) return 1;
  let inter = 0;
  for (const t of A) if (B.has(t)) inter++;
  return inter / (A.size + B.size - inter || 1);
}

// One direction: owner fetched own object; cross = other account
// fetched it; unauth = no credentials. Similarities computed in
// memory by the caller. -> { verdict, reasons }
// verdict: probable | clean | inconclusive
export function idorDecision({ owner, cross, unauth, simCrossOwner, simUnauthOwner }) {
  if (!owner || owner.error || !cross || cross.error)
    return { verdict: "inconclusive", reasons: ["owner or cross-account request failed/was denied"] };
  if (owner.status !== 200)
    return { verdict: "inconclusive", reasons: [`owner request returned HTTP ${owner.status}, not 200 — cannot establish the object baseline (check Account credentials/URL)`] };
  if ([401, 403, 404].includes(cross.status))
    return { verdict: "clean", reasons: [`cross-account request denied with HTTP ${cross.status}`] };
  if (cross.status !== 200)
    return { verdict: "inconclusive", reasons: [`cross-account request returned HTTP ${cross.status}`] };
  // Cross-account got 200. If unauthenticated also gets the same body,
  // the object is public — not an IDOR.
  if (unauth && !unauth.error && unauth.status === 200 && simUnauthOwner >= 0.8)
    return { verdict: "clean", reasons: ["unauthenticated request returns substantially the same body — object appears public, not an authorization bypass"] };
  if (simCrossOwner >= 0.8)
    return { verdict: "probable", reasons: [
      `cross-account request returned HTTP 200 with body similarity ${simCrossOwner.toFixed(2)} to the owner's response ` +
      `(owner ${owner.size} bytes sha256 ${String(owner.sha256).slice(0, 12)}…, cross ${cross.size} bytes sha256 ${String(cross.sha256).slice(0, 12)}…); ` +
      `unauthenticated ${unauth && !unauth.error ? `HTTP ${unauth.status}` : "request failed"}. Body content was not stored.`] };
  if (simCrossOwner < 0.5)
    return { verdict: "inconclusive", reasons: [
      `cross-account HTTP 200 but body similarity only ${simCrossOwner.toFixed(2)} — likely a generic/empty view; manual check needed`] };
  return { verdict: "inconclusive", reasons: [
    `cross-account HTTP 200 with partial body similarity ${simCrossOwner.toFixed(2)} — manual confirmation needed`] };
}
