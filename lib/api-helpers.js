// Shared API response hardening (Phase 2C): request ids on every API
// response (and in audit details where the caller records them), and
// standard rate-limit headers on rate-limited endpoints. Pure helpers —
// unit-tested without a server.
import { randomBytes, createHash, timingSafeEqual } from "node:crypto";

const REQUEST_ID_RE = /^[A-Za-z0-9._-]{8,64}$/;

// Honour a sane inbound x-request-id (proxy/trace correlation); anything
// else gets a fresh unguessable id. Never echo arbitrary header bytes
// into logs/audit.
export function requestId(req) {
  const inbound = req?.headers?.get?.("x-request-id");
  if (typeof inbound === "string" && REQUEST_ID_RE.test(inbound)) return inbound;
  return `req-${randomBytes(9).toString("hex")}`;
}

export function clientIp(req) {
  return req?.headers?.get?.("x-forwarded-for")?.split(",")[0]?.trim() || "local";
}

// Constant-time secret comparison via hashes (length-independent).
export function secretEquals(provided, expected) {
  if (typeof provided !== "string" || typeof expected !== "string" || !expected) return false;
  const a = createHash("sha256").update(provided).digest();
  const b = createHash("sha256").update(expected).digest();
  return timingSafeEqual(a, b);
}

export function bearerToken(req) {
  const auth = req?.headers?.get?.("authorization") || "";
  const m = auth.match(/^Bearer\s+(.+)$/i);
  return m ? m[1].trim() : null;
}

// rateLimit: { limit, remaining, resetSeconds } — emitted as the
// de-facto X-RateLimit-* trio plus Retry-After on 429s.
export function apiJson(body, { status = 200, requestId: rid = null, rateLimit = null, headers = {} } = {}) {
  const h = { ...headers };
  if (rid) h["x-request-id"] = rid;
  if (rateLimit) {
    h["x-ratelimit-limit"] = String(rateLimit.limit);
    h["x-ratelimit-remaining"] = String(Math.max(0, rateLimit.remaining));
    h["x-ratelimit-reset"] = String(Math.max(0, Math.ceil(rateLimit.resetSeconds)));
    if (status === 429) h["retry-after"] = String(Math.max(1, Math.ceil(rateLimit.resetSeconds)));
  }
  return Response.json(body, { status, headers: h });
}

// Sliding-window limiter state -> rateLimit descriptor for apiJson.
// hits: ascending timestamps (ms) already filtered to the window.
export function rateLimitInfo(hits, limit, windowMs, now = Date.now()) {
  const oldest = hits.length ? hits[0] : now;
  return {
    limit,
    remaining: Math.max(0, limit - hits.length),
    resetSeconds: hits.length ? Math.max(0, (oldest + windowMs - now) / 1000) : windowMs / 1000,
  };
}
