// Ownership verification (slice 3): proves control of one exact host via
// DNS TXT or a well-known file, so slice 4 Tier 2 active checks can be
// gated on it. Tokens are shown once, stored only as sha256 hashes, and
// never written to the audit log. Verification proves control — it is not
// legal authorization to test third-party services the host uses.
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { getDb } from "./store.js";
import { validateTargetUrl, resolveAndValidate, USER_AGENT } from "./policy.js";

export const PENDING_TTL_MS = 24 * 3600_000;        // 24h to place the token
export const VERIFIED_TTL_MS = 30 * 24 * 3600_000;  // 30 days once verified
export const MAX_PENDING_PER_HOST = 3;
export const TOKEN_PREFIX = "bfc-verify=";

export function generateToken() {
  return randomBytes(24).toString("hex"); // 48 hex chars
}
export function hashToken(token) {
  return createHash("sha256").update(String(token)).digest("hex");
}
export function tokenMatchesHash(token, tokenHash) {
  if (typeof token !== "string" || typeof tokenHash !== "string") return false;
  const a = Buffer.from(hashToken(token), "hex");
  const b = Buffer.from(tokenHash, "hex");
  return a.length === b.length && timingSafeEqual(a, b);
}
// Candidate token values found in a TXT record / file body. The check
// endpoint never receives the token back; it hashes what the host serves
// and compares against the stored hash.
export function extractTokenCandidates(text) {
  return [...String(text || "").matchAll(/bfc-verify=([a-f0-9]{32,128})/gi)].map((m) => m[1].toLowerCase());
}
export function pendingExpiresAt(now = Date.now()) { return new Date(now + PENDING_TTL_MS); }
export function verifiedExpiresAt(now = Date.now()) { return new Date(now + VERIFIED_TTL_MS); }

// Status as of `now`: a pending/verified row past its expiry is expired,
// whatever the stored status says.
export function effectiveStatus(row, now = Date.now()) {
  if (!row) return null;
  if (row.status === "revoked") return "revoked";
  const exp = row.expires_at ? Date.parse(row.expires_at) : NaN;
  if ((row.status === "pending" || row.status === "verified") && !Number.isNaN(exp) && exp <= now)
    return "expired";
  return row.status;
}

let verifySchemaReady = null;
async function ensureVerifySchema(db) {
  if (!verifySchemaReady) {
    verifySchemaReady = (async () => {
      await db`CREATE TABLE IF NOT EXISTS verifications (
        id text PRIMARY KEY,
        host text NOT NULL,
        token_hash text NOT NULL,
        method text,
        status text NOT NULL DEFAULT 'pending',
        created_at timestamptz NOT NULL DEFAULT now(),
        verified_at timestamptz,
        expires_at timestamptz NOT NULL
      )`;
      await db`CREATE INDEX IF NOT EXISTS verifications_host_idx ON verifications (host, created_at DESC)`;
      await db`CREATE TABLE IF NOT EXISTS audit_log (
        id bigserial PRIMARY KEY,
        host text,
        action text NOT NULL,
        detail text,
        created_at timestamptz NOT NULL DEFAULT now()
      )`;
      await db`CREATE INDEX IF NOT EXISTS audit_log_host_idx ON audit_log (host, created_at DESC)`;
    })();
    verifySchemaReady.catch(() => { verifySchemaReady = null; });
  }
  return verifySchemaReady;
}

// Audit detail must never contain tokens/secrets — callers pass only
// actions, methods, counts and decision reasons.
export async function audit(host, action, detail) {
  const db = getDb();
  if (!db) return;
  try {
    await ensureVerifySchema(db);
    await db`INSERT INTO audit_log (host, action, detail)
             VALUES (${host || null}, ${action}, ${String(detail || "").slice(0, 500)})`;
  } catch (e) {
    console.error("audit log failed:", e?.name || "Error");
  }
}

export function verificationConfigured() {
  return Boolean(getDb());
}

const NO_DB = { ok: false, status: 503, error: "Ownership verification needs server persistence (DATABASE_URL), which is not configured on this deployment. Tier 1 scanning is unaffected." };

export async function startVerification(host, now = Date.now()) {
  const db = getDb();
  if (!db) return NO_DB;
  try {
    await ensureVerifySchema(db);
    const pending = await db`
      SELECT count(*)::int AS n FROM verifications
      WHERE host = ${host} AND status = 'pending' AND expires_at > now()`;
    if (pending[0].n >= MAX_PENDING_PER_HOST)
      return { ok: false, status: 429, error: `Too many pending verifications for ${host} (max ${MAX_PENDING_PER_HOST}). Complete or let one expire first.` };
    const id = randomBytes(12).toString("hex");
    const token = generateToken();
    const expiresAt = pendingExpiresAt(now);
    await db`INSERT INTO verifications (id, host, token_hash, status, expires_at)
             VALUES (${id}, ${host}, ${hashToken(token)}, 'pending', ${expiresAt.toISOString()})`;
    await audit(host, "verify.start", `verification ${id} started; pending until ${expiresAt.toISOString()}`);
    return {
      ok: true, id, host, token, expiresAt: expiresAt.toISOString(),
      instructions: {
        dnsTxt: {
          recordName: `_bugfinder-creed.${host}`,
          recordType: "TXT",
          recordValue: `${TOKEN_PREFIX}${token}`,
          note: `Add this TXT record at _bugfinder-creed.${host}. DNS changes can take minutes to propagate.`,
        },
        wellKnownFile: {
          url: `https://${host}/.well-known/bugfinder-creed.txt`,
          fileContents: `${TOKEN_PREFIX}${token}`,
          note: `Serve a plain-text file at https://${host}/.well-known/bugfinder-creed.txt containing exactly the line above (extra lines are ignored). Redirects to a different host are not followed.`,
        },
      },
    };
  } catch (e) {
    console.error("verify start failed:", e?.name || "Error");
    return { ok: false, status: 502, error: "Verification storage is unavailable right now. Try again in a moment." };
  }
}

async function dohTxt(name) {
  try {
    const r = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=TXT`, {
      headers: { "user-agent": USER_AGENT, accept: "application/dns-json" },
      signal: AbortSignal.timeout(6000),
    });
    if (!r.ok) return { values: [], error: `DoH lookup returned HTTP ${r.status}` };
    const data = await r.json();
    const values = (data.Answer || []).map((a) => String(a.data).replace(/"\s+"/g, "").replace(/^"|"$/g, ""));
    return { values, error: null };
  } catch {
    return { values: [], error: "DoH lookup failed or timed out" };
  }
}

const MAX_VERIFY_FILE_BYTES = 16 * 1024;
async function fetchWellKnown(host) {
  let url = `https://${host}/.well-known/bugfinder-creed.txt`;
  for (let hop = 0; hop <= 2; hop++) {
    const v = validateTargetUrl(url);
    if (!v.ok) return { text: null, detail: `blocked by policy: ${v.error}` };
    if (v.host !== host) return { text: null, detail: `redirect to different host (${v.host}) is not followed` };
    try { await resolveAndValidate(v.host); }
    catch (e) { return { text: null, detail: e.message }; }
    let res;
    try {
      res = await fetch(url, {
        method: "GET", redirect: "manual",
        headers: { "user-agent": USER_AGENT, accept: "text/plain,*/*;q=0.5" },
        signal: AbortSignal.timeout(8000),
      });
    } catch {
      return { text: null, detail: "fetch failed or timed out" };
    }
    if ([301, 302, 303, 307, 308].includes(res.status) && res.headers.get("location")) {
      url = new URL(res.headers.get("location"), url).toString();
      try { await res.body?.cancel(); } catch {}
      continue;
    }
    if (!res.ok) return { text: null, detail: `HTTP ${res.status}` };
    const reader = res.body?.getReader();
    if (!reader) return { text: "", detail: "empty body" };
    const chunks = []; let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > MAX_VERIFY_FILE_BYTES) { try { await reader.cancel(); } catch {} break; }
      chunks.push(Buffer.from(value));
    }
    return { text: Buffer.concat(chunks).toString("utf8"), detail: "fetched" };
  }
  return { text: null, detail: "too many redirects" };
}

export async function checkVerification(id, now = Date.now()) {
  const db = getDb();
  if (!db) return NO_DB;
  if (typeof id !== "string" || !/^[a-f0-9]{8,64}$/.test(id))
    return { ok: false, status: 400, error: "Invalid verification id." };
  try {
    await ensureVerifySchema(db);
    const rows = await db`SELECT * FROM verifications WHERE id = ${id} LIMIT 1`;
    const row = rows[0];
    if (!row) return { ok: false, status: 404, error: "Verification not found. Start a new one." };
    const status = effectiveStatus(row, now);
    if (status !== "pending") {
      await audit(row.host, "verify.check", `verification ${id} already ${status}`);
      return { ok: true, id, host: row.host, status, method: row.method || null,
               expiresAt: row.expires_at, verifiedAt: row.verified_at || null,
               detail: status === "verified" ? "Already verified." : `Verification is ${status}; start a new one.` };
    }
    const [dns, file] = await Promise.all([
      dohTxt(`_bugfinder-creed.${row.host}`),
      fetchWellKnown(row.host),
    ]);
    const dnsMatch = dns.values.some((v) =>
      extractTokenCandidates(v).some((t) => tokenMatchesHash(t, row.token_hash)));
    const fileMatch = file.text !== null &&
      extractTokenCandidates(file.text).some((t) => tokenMatchesHash(t, row.token_hash));
    const method = dnsMatch ? "dns-txt" : fileMatch ? "well-known-file" : null;
    if (!method) {
      const detail = {
        dnsTxt: dns.error || (dns.values.length
          ? `TXT record(s) found at _bugfinder-creed.${row.host} but none matches this token.`
          : `No TXT record found at _bugfinder-creed.${row.host} yet (propagation can take minutes).`),
        wellKnownFile: file.text === null
          ? `Could not read https://${row.host}/.well-known/bugfinder-creed.txt (${file.detail}).`
          : "File fetched but it does not contain this token.",
      };
      await audit(row.host, "verify.check", `verification ${id} not found yet (dns: ${dns.values.length} record(s), file: ${file.detail})`);
      return { ok: true, id, host: row.host, status: "pending", method: null,
               expiresAt: row.expires_at, detail };
    }
    const expiresAt = verifiedExpiresAt(now);
    await db`UPDATE verifications
             SET status = 'verified', method = ${method},
                 verified_at = ${new Date(now).toISOString()}, expires_at = ${expiresAt.toISOString()}
             WHERE id = ${id}`;
    await audit(row.host, "verify.verified", `verification ${id} verified via ${method}; expires ${expiresAt.toISOString()}`);
    return { ok: true, id, host: row.host, status: "verified", method,
             verifiedAt: new Date(now).toISOString(), expiresAt: expiresAt.toISOString(),
             detail: `Ownership of ${row.host} verified via ${method === "dns-txt" ? "DNS TXT" : "well-known file"}. Valid for 30 days, exact host only.` };
  } catch (e) {
    console.error("verify check failed:", e?.name || "Error");
    return { ok: false, status: 502, error: "Verification check failed. Try again in a moment." };
  }
}

// Latest row for an exact host (any status), or null. Scope decisions use
// this so revoked/expired states produce explicit reasons.
export async function latestVerification(host) {
  const db = getDb();
  if (!db) return null;
  await ensureVerifySchema(db);
  const rows = await db`SELECT * FROM verifications WHERE host = ${host}
                        ORDER BY created_at DESC LIMIT 1`;
  return rows[0] || null;
}

export async function verificationStatus(host, now = Date.now()) {
  const db = getDb();
  if (!db) return NO_DB;
  try {
    const row = await latestVerification(host);
    if (!row) return { ok: true, host, verified: false, status: "none" };
    const status = effectiveStatus(row, now);
    return { ok: true, host, verified: status === "verified", status,
             method: row.method || null, verifiedAt: row.verified_at || null,
             expiresAt: row.expires_at };
  } catch (e) {
    console.error("verify status failed:", e?.name || "Error");
    return { ok: false, status: 502, error: "Verification storage is unavailable right now." };
  }
}

export async function revokeVerification(id, token) {
  const db = getDb();
  if (!db) return NO_DB;
  if (typeof id !== "string" || !/^[a-f0-9]{8,64}$/.test(id) || typeof token !== "string")
    return { ok: false, status: 400, error: "Verification id and token are required." };
  try {
    await ensureVerifySchema(db);
    const rows = await db`SELECT * FROM verifications WHERE id = ${id} LIMIT 1`;
    const row = rows[0];
    // Same response for unknown id and wrong token: no oracle.
    if (!row || !tokenMatchesHash(token.trim().toLowerCase(), row.token_hash))
      return { ok: false, status: 403, error: "Revoke requires the token issued for this verification." };
    await db`UPDATE verifications SET status = 'revoked' WHERE id = ${id}`;
    await audit(row.host, "verify.revoke", `verification ${id} revoked by token holder`);
    return { ok: true, id, host: row.host, status: "revoked" };
  } catch (e) {
    console.error("verify revoke failed:", e?.name || "Error");
    return { ok: false, status: 502, error: "Verification storage is unavailable right now." };
  }
}
