// Developer API keys (Phase 3C).
//
// Keys look like `bfc_live_<48 hex>`, are shown exactly once at
// creation, and only their sha256 hash is stored — same contract as
// verification/monitor tokens. Each key carries a daily scan quota
// (default 100/day, UTC day) counted in api_key_usage; consuming
// quota is one atomic upsert so parallel calls cannot overshoot.
//
// Key creation is unauthenticated by design (self-serve), so it is
// capped per IP per day (hashed IP, like monitors) to stop quota
// farming. Without DATABASE_URL the service refuses honestly (503).
//
// The service is dependency-injected (store/now) so create/auth/
// revoke/quota are unit-tested with a mock store — no DB, no network.
import { randomBytes, createHash, timingSafeEqual } from "node:crypto";
import { getDb } from "./store.js";
import { hashIp } from "./monitors.js";
import { audit } from "./verify.js";

export const API_KEY_PREFIX = "bfc_live_";
export const DEFAULT_RATE_PER_DAY = 100;
export const MAX_RATE_PER_DAY = 1000;
export const MAX_KEYS_PER_IP_PER_DAY = 5;
export const API_KEY_RE = /^bfc_live_[a-f0-9]{48}$/;

const NO_DB = {
  ok: false, status: 503,
  error: "Developer API keys need server persistence (DATABASE_URL), which is not configured on this deployment. The web Tier 1 scan is unaffected.",
};

export function apiKeysConfigured() {
  return Boolean(getDb());
}

export function generateApiKey() {
  return API_KEY_PREFIX + randomBytes(24).toString("hex");
}

export function hashApiKey(key) {
  return createHash("sha256").update(String(key)).digest("hex");
}

export function isApiKeyFormat(key) {
  return typeof key === "string" && API_KEY_RE.test(key.trim());
}

// Display-safe prefix: enough to identify a key in a list, useless
// for authentication. Stored alongside the hash.
export function keyDisplayPrefix(key) {
  return isApiKeyFormat(key) ? `${API_KEY_PREFIX}${key.trim().slice(API_KEY_PREFIX.length, API_KEY_PREFIX.length + 6)}…` : null;
}

export function utcDay(now = Date.now()) {
  return new Date(now).toISOString().slice(0, 10);
}

export function secondsUntilUtcMidnight(now = Date.now()) {
  const d = new Date(now);
  const next = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1);
  return Math.max(1, Math.ceil((next - now) / 1000));
}

// Public shape: never key_hash, never creator IP hash.
export function publicApiKey(row, usageToday = null, now = Date.now()) {
  if (!row) return null;
  const ratePerDay = Number(row.rate_per_day) || DEFAULT_RATE_PER_DAY;
  return {
    id: row.id,
    prefix: row.prefix,
    label: row.label || null,
    createdAt: row.created_at || null,
    lastUsedAt: row.last_used_at || null,
    revoked: Boolean(row.revoked),
    ratePerDay,
    ...(usageToday === null ? {} : {
      usageToday,
      remainingToday: Math.max(0, ratePerDay - usageToday),
      quotaResetsInSeconds: secondsUntilUtcMidnight(now),
    }),
  };
}

function sanitizeLabel(label) {
  if (label === undefined || label === null || label === "") return null;
  if (typeof label !== "string") return undefined;
  const clean = label.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, 80);
  return clean || null;
}

// ---- Default Neon-backed store -------------------------------------
let apiKeySchemaReady = null;
async function ensureApiKeySchema(db) {
  if (!apiKeySchemaReady) {
    apiKeySchemaReady = (async () => {
      await db`CREATE TABLE IF NOT EXISTS api_keys (
        id text PRIMARY KEY,
        key_hash text NOT NULL UNIQUE,
        prefix text NOT NULL,
        label text,
        created_at timestamptz NOT NULL DEFAULT now(),
        last_used_at timestamptz,
        revoked boolean NOT NULL DEFAULT false,
        rate_per_day integer NOT NULL DEFAULT 100,
        creator_ip_hash text
      )`;
      await db`CREATE INDEX IF NOT EXISTS api_keys_creator_idx ON api_keys (creator_ip_hash, created_at DESC)`;
      await db`CREATE TABLE IF NOT EXISTS api_key_usage (
        key_id text NOT NULL,
        day date NOT NULL,
        count integer NOT NULL DEFAULT 0,
        PRIMARY KEY (key_id, day)
      )`;
    })();
    apiKeySchemaReady.catch(() => { apiKeySchemaReady = null; });
  }
  return apiKeySchemaReady;
}

function neonApiKeyStore() {
  const db = getDb();
  if (!db) return null;
  return {
    async countCreatedByIpSince(ipHash, sinceIso) {
      await ensureApiKeySchema(db);
      const rows = await db`SELECT count(*)::int AS n FROM api_keys
        WHERE creator_ip_hash = ${ipHash} AND created_at >= ${sinceIso}`;
      return rows[0].n;
    },
    async insertKey(row) {
      await ensureApiKeySchema(db);
      await db`INSERT INTO api_keys
        (id, key_hash, prefix, label, rate_per_day, creator_ip_hash)
        VALUES (${row.id}, ${row.key_hash}, ${row.prefix}, ${row.label},
                ${row.rate_per_day}, ${row.creator_ip_hash})`;
      const rows = await db`SELECT * FROM api_keys WHERE id = ${row.id} LIMIT 1`;
      return rows[0];
    },
    async getKeyByHash(keyHash) {
      await ensureApiKeySchema(db);
      const rows = await db`SELECT * FROM api_keys WHERE key_hash = ${keyHash} LIMIT 1`;
      return rows[0] || null;
    },
    async touchKey(id, atIso) {
      await ensureApiKeySchema(db);
      await db`UPDATE api_keys SET last_used_at = ${atIso} WHERE id = ${id}`;
    },
    async revokeKey(id) {
      await ensureApiKeySchema(db);
      await db`UPDATE api_keys SET revoked = true WHERE id = ${id}`;
      const rows = await db`SELECT * FROM api_keys WHERE id = ${id} LIMIT 1`;
      return rows[0] || null;
    },
    async getUsage(keyId, day) {
      await ensureApiKeySchema(db);
      const rows = await db`SELECT count FROM api_key_usage
        WHERE key_id = ${keyId} AND day = ${day} LIMIT 1`;
      return rows[0]?.count || 0;
    },
    // Atomic consume: increments only while under the limit. Returns
    // the new count, or null when the quota is already exhausted.
    async consumeUsage(keyId, day, limit) {
      await ensureApiKeySchema(db);
      const rows = await db`INSERT INTO api_key_usage (key_id, day, count)
        VALUES (${keyId}, ${day}, 1)
        ON CONFLICT (key_id, day) DO UPDATE SET count = api_key_usage.count + 1
          WHERE api_key_usage.count < ${limit}
        RETURNING count`;
      return rows[0]?.count ?? null;
    },
  };
}

// ---- Service (injectable for tests) --------------------------------
export function createApiKeyService(deps = {}) {
  const store = deps.store !== undefined ? deps.store : neonApiKeyStore();
  const auditFn = deps.auditFn || audit;
  const nowFn = deps.nowFn || (() => Date.now());

  async function createKey(input = {}, { ip = "local", requestId = null } = {}) {
    if (!store) return NO_DB;
    const label = sanitizeLabel(input.label);
    if (label === undefined)
      return { ok: false, status: 400, error: "label must be a string of at most 80 characters." };
    // ratePerDay is operator-settable in code/tests; the public route
    // does not pass it through, so self-serve keys always get default.
    let ratePerDay = DEFAULT_RATE_PER_DAY;
    if (input.ratePerDay !== undefined) {
      ratePerDay = Number(input.ratePerDay);
      if (!Number.isInteger(ratePerDay) || ratePerDay < 1 || ratePerDay > MAX_RATE_PER_DAY)
        return { ok: false, status: 400, error: `ratePerDay must be an integer between 1 and ${MAX_RATE_PER_DAY}.` };
    }
    try {
      const now = nowFn();
      const ipHash = hashIp(ip);
      const since = new Date(now - 24 * 3600_000).toISOString();
      const created = await store.countCreatedByIpSince(ipHash, since);
      if (created >= MAX_KEYS_PER_IP_PER_DAY)
        return { ok: false, status: 429, error: `Rate limit: ${MAX_KEYS_PER_IP_PER_DAY} API keys/day per IP. Revoke an old key or try again tomorrow.`, rateLimit: { limit: MAX_KEYS_PER_IP_PER_DAY, remaining: 0, resetSeconds: 24 * 3600 } };
      const key = generateApiKey();
      const row = await store.insertKey({
        id: randomBytes(12).toString("hex"),
        key_hash: hashApiKey(key),
        prefix: keyDisplayPrefix(key),
        label,
        rate_per_day: ratePerDay,
        creator_ip_hash: ipHash,
      });
      await auditFn(null, "apikey.create",
        `key ${row.id} prefix=${row.prefix} rate=${ratePerDay}/day${requestId ? ` req=${requestId}` : ""}`);
      return {
        ok: true, status: 201,
        // Shown exactly once; only the hash is stored.
        apiKey: key,
        note: "Save this API key now — it is shown once. Only its hash is stored; a lost key cannot be recovered, create a new one.",
        key: publicApiKey(row, 0, now),
        rateLimit: { limit: MAX_KEYS_PER_IP_PER_DAY, remaining: MAX_KEYS_PER_IP_PER_DAY - created - 1, resetSeconds: 24 * 3600 },
      };
    } catch (e) {
      console.error("api key create failed:", e?.name || "Error");
      return { ok: false, status: 502, error: "API key storage is unavailable right now. Try again in a moment." };
    }
  }

  // Returns { ok, key(row), usageToday, rateLimit } or a 401 shape.
  // Unknown, malformed and revoked keys are indistinguishable.
  async function authenticate(token) {
    // Missing/malformed credentials are 401 even without a DB;
    // only a well-formed key needs the store to verify.
    if (!isApiKeyFormat(token))
      return { ok: false, status: 401, error: "Missing or invalid API key. Send it as: Authorization: Bearer bfc_live_…" };
    if (!store) return NO_DB;
    try {
      const row = await store.getKeyByHash(hashApiKey(token.trim()));
      // Constant-time confirmation on top of the indexed hash lookup.
      const hashOk = row && timingSafeEqual(
        Buffer.from(hashApiKey(token.trim()), "hex"),
        Buffer.from(String(row.key_hash).padEnd(64, "0").slice(0, 64), "hex"));
      if (!row || !hashOk || row.revoked)
        return { ok: false, status: 401, error: "Missing or invalid API key. Send it as: Authorization: Bearer bfc_live_…" };
      const now = nowFn();
      const usageToday = await store.getUsage(row.id, utcDay(now));
      return {
        ok: true, keyRow: row, usageToday,
        key: publicApiKey(row, usageToday, now),
        rateLimit: {
          limit: Number(row.rate_per_day) || DEFAULT_RATE_PER_DAY,
          remaining: Math.max(0, (Number(row.rate_per_day) || DEFAULT_RATE_PER_DAY) - usageToday),
          resetSeconds: secondsUntilUtcMidnight(now),
        },
      };
    } catch (e) {
      console.error("api key auth failed:", e?.name || "Error");
      return { ok: false, status: 502, error: "API key storage is unavailable right now." };
    }
  }

  // Consume one scan from today's quota. Call after input validation
  // so malformed requests do not burn quota.
  async function consumeQuota(keyRow) {
    if (!store) return NO_DB;
    try {
      const now = nowFn();
      const limit = Number(keyRow.rate_per_day) || DEFAULT_RATE_PER_DAY;
      const count = await store.consumeUsage(keyRow.id, utcDay(now), limit);
      if (count === null)
        return {
          ok: false, status: 429,
          error: `Daily quota exhausted: ${limit} scans/day for this API key. Quota resets at UTC midnight.`,
          rateLimit: { limit, remaining: 0, resetSeconds: secondsUntilUtcMidnight(now) },
        };
      // Best-effort last-used stamp; never blocks the scan.
      try { await store.touchKey(keyRow.id, new Date(now).toISOString()); } catch { /* ignore */ }
      return {
        ok: true, usageToday: count,
        rateLimit: { limit, remaining: Math.max(0, limit - count), resetSeconds: secondsUntilUtcMidnight(now) },
      };
    } catch (e) {
      console.error("api key quota failed:", e?.name || "Error");
      return { ok: false, status: 502, error: "API key storage is unavailable right now." };
    }
  }

  async function revokeKey(token, { requestId = null } = {}) {
    if (!isApiKeyFormat(token))
      return { ok: false, status: 401, error: "Revoking requires the API key itself (Authorization: Bearer bfc_live_…)." };
    if (!store) return NO_DB;
    try {
      const row = await store.getKeyByHash(hashApiKey(token.trim()));
      if (!row)
        return { ok: false, status: 401, error: "Revoking requires the API key itself (Authorization: Bearer bfc_live_…)." };
      const alreadyRevoked = Boolean(row.revoked);
      const updated = alreadyRevoked ? row : await store.revokeKey(row.id);
      await auditFn(null, "apikey.revoke",
        `key ${row.id} prefix=${row.prefix} alreadyRevoked=${alreadyRevoked}${requestId ? ` req=${requestId}` : ""}`);
      return { ok: true, revoked: true, alreadyRevoked, key: publicApiKey(updated, null, nowFn()) };
    } catch (e) {
      console.error("api key revoke failed:", e?.name || "Error");
      return { ok: false, status: 502, error: "API key storage is unavailable right now." };
    }
  }

  return { createKey, authenticate, consumeQuota, revokeKey };
}

export function apiKeyService() {
  return createApiKeyService();
}
