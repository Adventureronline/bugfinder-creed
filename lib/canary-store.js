// Canary hit persistence (Phase 3B): Neon table canary_hits.
// Stores ONLY the token hash, expiry, hit timestamp/count and a
// salted hash of the source IP — never the token, never the raw IP,
// never request headers/body. Without DATABASE_URL the canary is
// unavailable and callers say so honestly.
import { getDb } from "./store.js";

let schemaReady = null;
async function ensureSchema(db) {
  if (!schemaReady) {
    schemaReady = (async () => {
      await db`CREATE TABLE IF NOT EXISTS canary_hits (
        token_hash text PRIMARY KEY,
        expires_at timestamptz NOT NULL,
        hit_at timestamptz,
        hit_count int NOT NULL DEFAULT 0,
        source_ip_hash text,
        created_at timestamptz NOT NULL DEFAULT now()
      )`;
    })();
    schemaReady.catch(() => { schemaReady = null; });
  }
  return schemaReady;
}

export function canaryStoreConfigured() {
  return Boolean(process.env.DATABASE_URL);
}

// db injectable for tests (tagged-template compatible).
export async function recordCanaryHit({ tokenHash, expiresAt, sourceIpHash }, db = getDb()) {
  if (!db) return { recorded: false, reason: "not-configured" };
  try {
    await ensureSchema(db);
    await db`
      INSERT INTO canary_hits (token_hash, expires_at, hit_at, hit_count, source_ip_hash)
      VALUES (${tokenHash}, ${expiresAt}, now(), 1, ${sourceIpHash})
      ON CONFLICT (token_hash) DO UPDATE
        SET hit_at = now(), hit_count = canary_hits.hit_count + 1,
            source_ip_hash = EXCLUDED.source_ip_hash`;
    return { recorded: true };
  } catch (e) {
    console.error("canary hit record failed:", e?.name || "Error");
    return { recorded: false, reason: "db-error" };
  }
}

export async function getCanaryStatus(tokenHash, db = getDb()) {
  if (!db) return null;
  try {
    await ensureSchema(db);
    const rows = await db`
      SELECT hit_at, hit_count, expires_at FROM canary_hits
      WHERE token_hash = ${tokenHash} LIMIT 1`;
    const row = rows[0];
    if (!row) return { hit: false, hitAt: null, hitCount: 0 };
    return {
      hit: Boolean(row.hit_at),
      hitAt: row.hit_at ? new Date(row.hit_at).toISOString() : null,
      hitCount: row.hit_count || 0,
    };
  } catch (e) {
    console.error("canary status lookup failed:", e?.name || "Error");
    return null;
  }
}
