// Blind-SSRF canary tokens (Phase 3B).
//
// The canary is OUR OWN public endpoint (/api/canary/[token]): the
// scanner injects its URL into a URL-like parameter on a verified
// host, and a recorded hit proves the target server fetched an
// attacker-supplied URL. No internal address is ever involved, and
// the endpoint returns a fixed "ok" text — no data, no redirect.
//
// Tokens are HMAC-signed and expire in 1 hour, so the hit endpoint
// cannot be used to create unbounded rows or to probe other people's
// tokens: token = <random>.<expiryEpoch>.<hmac>. The secret comes
// from BFC_CANARY_SECRET (operator-set); without it the hosted canary
// is disabled honestly (503), never faked. Only the token HASH and a
// salted hash of the source IP are stored.
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";

export const CANARY_TTL_MS = 3600_000; // 1 hour

export function canaryConfigured() {
  return Boolean(process.env.BFC_CANARY_SECRET);
}

export function mintCanaryToken(secret, now = Date.now()) {
  if (!secret) throw new Error("canary secret not configured");
  const random = randomBytes(16).toString("hex"); // 128 bits
  const expiry = Math.floor((now + CANARY_TTL_MS) / 1000);
  const payload = `${random}.${expiry}`;
  const sig = createHmac("sha256", secret).update(payload).digest("hex").slice(0, 32);
  return { token: `${payload}.${sig}`, expiresAt: new Date(expiry * 1000).toISOString() };
}

// -> { ok, expired?, expiresAt? } — signature checked constant-time.
export function verifyCanaryToken(token, secret, now = Date.now()) {
  if (!secret || typeof token !== "string") return { ok: false };
  const m = token.match(/^([a-f0-9]{32})\.(\d{10})\.([a-f0-9]{32})$/);
  if (!m) return { ok: false };
  const [, random, expiryStr, sig] = m;
  const expected = createHmac("sha256", secret)
    .update(`${random}.${expiryStr}`).digest("hex").slice(0, 32);
  const a = Buffer.from(sig), b = Buffer.from(expected);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return { ok: false };
  const expiresAtMs = Number(expiryStr) * 1000;
  if (expiresAtMs <= now) return { ok: false, expired: true, expiresAt: new Date(expiresAtMs).toISOString() };
  return { ok: true, expiresAt: new Date(expiresAtMs).toISOString() };
}

export function hashCanaryToken(token) {
  return createHash("sha256").update(String(token)).digest("hex");
}
export function hashSourceIp(ip, secret) {
  return createHmac("sha256", secret || "bfc-canary")
    .update(String(ip || "unknown")).digest("hex").slice(0, 32);
}
