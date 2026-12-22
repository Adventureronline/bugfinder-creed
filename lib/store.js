// Scan persistence (slice 2): Neon Postgres via @neondatabase/serverless.
// DATABASE_URL comes from the environment only — never hardcoded, never
// logged. Without it the app degrades to slice-1 browser-local reports.
// Reports are private-by-link: unguessable ids, no listing endpoint.
import { neon } from "@neondatabase/serverless";
import { buildScanDiff } from "./diff.js";

export const MAX_REPORT_BYTES = 512 * 1024;

// New ids are 24 hex chars (96 bits). Old 8-char browser-local ids stay
// valid for localStorage fallback; the API simply 404s for them.
export function isValidScanId(id) {
  return typeof id === "string" && /^[a-f0-9]{8,64}$/.test(id);
}

export function persistenceConfigured() {
  return Boolean(process.env.DATABASE_URL);
}

let sqlClient = null;
let schemaReady = null;
function sql() {
  if (!persistenceConfigured()) return null;
  if (!sqlClient) sqlClient = neon(process.env.DATABASE_URL);
  return sqlClient;
}

// Shared handle for slice-3 verification tables (lib/verify.js).
// Returns null when DATABASE_URL is unset — callers degrade honestly.
export function getDb() {
  return sql();
}

async function ensureSchema(db) {
  if (!schemaReady) {
    schemaReady = (async () => {
      await db`CREATE TABLE IF NOT EXISTS scans (
        id text PRIMARY KEY,
        host text NOT NULL,
        final_url text,
        started_at timestamptz,
        ruleset text,
        report jsonb NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now()
      )`;
      await db`CREATE INDEX IF NOT EXISTS scans_host_started_idx ON scans (host, started_at DESC)`;
    })();
    // A failed DDL must not poison every later request in this instance.
    schemaReady.catch(() => { schemaReady = null; });
  }
  return schemaReady;
}

// Returns { persisted, diff, firstRecorded, reason? } — never throws;
// a DB outage must not lose the scan the user just ran.
export async function saveScan(report) {
  const db = sql();
  if (!db) return { persisted: false, diff: null, firstRecorded: false, reason: "not-configured" };
  const serialized = JSON.stringify(report);
  if (serialized.length > MAX_REPORT_BYTES)
    return { persisted: false, diff: null, firstRecorded: false, reason: "report-too-large" };
  try {
    await ensureSchema(db);
    const host = report.target.host;
    const prevRows = await db`
      SELECT report FROM scans
      WHERE host = ${host} AND id <> ${report.id}
      ORDER BY started_at DESC NULLS LAST LIMIT 1`;
    const previous = prevRows[0]?.report || null;
    const diff = buildScanDiff(previous, report);
    // Store the report with its diff/persisted flags so a shared link
    // shows the same overview the scanner saw.
    const stored = { ...report, persisted: true, diff, firstRecorded: !previous };
    await db`
      INSERT INTO scans (id, host, final_url, started_at, ruleset, report)
      VALUES (${report.id}, ${host}, ${report.target.finalUrl}, ${report.startedAt},
              ${report.rulesetVersion}, ${JSON.stringify(stored)}::jsonb)
      ON CONFLICT (id) DO NOTHING`;
    return { persisted: true, diff, firstRecorded: !previous };
  } catch (e) {
    // Log the error class only — messages can embed connection details.
    console.error("scan persistence failed:", e?.name || "Error");
    return { persisted: false, diff: null, firstRecorded: false, reason: "db-error" };
  }
}

export async function getScan(id) {
  const db = sql();
  if (!db || !isValidScanId(id)) return null;
  try {
    await ensureSchema(db);
    const rows = await db`SELECT report FROM scans WHERE id = ${id} LIMIT 1`;
    return rows[0]?.report || null;
  } catch (e) {
    console.error("scan lookup failed:", e?.name || "Error");
    return null;
  }
}
