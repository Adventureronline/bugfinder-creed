// Scheduled Tier 1 monitoring (Phase 2C; Phase 6C subdomain snapshots
// + diff alerts v2 in lib/subdomain-monitor.js).
//
// A monitor re-runs the passive Tier 1 scan of one URL on a cadence
// (>= 24h), stores each report, and diffs against the previous monitor
// scan. Alerts are the diff summary in the UI plus an optional webhook
// POST of a redacted summary (counts + finding titles only — never the
// report body, evidence, or any token).
//
// Ownership model mirrors slice 3: creating a monitor returns a
// one-time manage token; only its sha256 hash is stored. Run/delete
// require that token, or the operator's BFC_CRON_SECRET for scheduled
// runs. Status by unguessable id is read-only and token-free.
//
// The service is dependency-injected (store/scan/save/get/webhook/now)
// so the whole lifecycle is unit-tested with mocks — no DB, no network.
import { randomBytes, createHash } from "node:crypto";
import { getDb, saveScan, getScan } from "./store.js";
import { runTier1Scan } from "./scan.js";
import { buildScanDiff } from "./diff.js";
import { validateTargetUrl, resolveAndValidate, USER_AGENT } from "./policy.js";
import { generateToken, hashToken, tokenMatchesHash, audit } from "./verify.js";
import { redactSecrets } from "./redact.js";
import { buildSubdomainSnapshot, buildMonitorAlerts, mergeAlertHistory } from "./subdomain-monitor.js";

export const MIN_CADENCE_HOURS = 24;
export const MAX_CADENCE_HOURS = 24 * 30;
export const MAX_MONITORS_PER_IP_PER_DAY = 5;
export const MONITOR_ID_RE = /^[a-f0-9]{24}$/;

const NO_DB = {
  ok: false, status: 503,
  error: "Monitoring needs server persistence (DATABASE_URL), which is not configured on this deployment. Tier 1 scanning is unaffected.",
};

export function monitorsConfigured() {
  return Boolean(getDb());
}

export function hashIp(ip) {
  return createHash("sha256").update(String(ip || "local")).digest("hex");
}

// Next scheduled run for a monitor row (null until first run).
export function nextRunAt(row) {
  if (!row?.last_run_at) return null;
  const cadenceMs = Math.max(MIN_CADENCE_HOURS, Number(row.cadence_hours) || MIN_CADENCE_HOURS) * 3600_000;
  return new Date(Date.parse(row.last_run_at) + cadenceMs).toISOString();
}

export function isDue(row, now = Date.now()) {
  if (!row?.active) return false;
  if (!row.last_run_at) return true;
  const next = nextRunAt(row);
  return next !== null && Date.parse(next) <= now;
}

// Public status shape: never token_hash, never the webhook URL (it can
// embed a secret path), never creator IP hash.
export function publicMonitor(row, now = Date.now()) {
  if (!row) return null;
  return {
    id: row.id,
    host: row.host,
    url: row.url,
    cadenceHours: Number(row.cadence_hours),
    active: Boolean(row.active),
    createdAt: row.created_at || null,
    lastRunAt: row.last_run_at || null,
    lastScanId: row.last_scan_id || null,
    nextRunAt: nextRunAt(row),
    due: isDue(row, now),
    webhookConfigured: Boolean(row.webhook_url),
    lastDiff: row.last_diff || null,
    subdomainSnapshot: row.subdomain_snapshot || null,
    alertHistory: Array.isArray(row.alert_history) ? row.alert_history : [],
  };
}

function validateMonitorInput({ url, cadenceHours, webhookUrl }) {
  const v = validateTargetUrl(url);
  if (!v.ok) return { ok: false, status: 400, error: v.error };
  const cadence = cadenceHours === undefined || cadenceHours === null
    ? MIN_CADENCE_HOURS : Number(cadenceHours);
  if (!Number.isInteger(cadence) || cadence < MIN_CADENCE_HOURS || cadence > MAX_CADENCE_HOURS)
    return { ok: false, status: 400, error: `cadenceHours must be an integer between ${MIN_CADENCE_HOURS} and ${MAX_CADENCE_HOURS} (daily at most — monitoring is not a load test).` };
  let webhook = null;
  if (webhookUrl !== undefined && webhookUrl !== null && webhookUrl !== "") {
    const w = validateTargetUrl(webhookUrl);
    if (!w.ok) return { ok: false, status: 400, error: `Invalid webhookUrl: ${w.error}` };
    if (w.url.protocol !== "https:")
      return { ok: false, status: 400, error: "webhookUrl must be https." };
    webhook = w.url.toString();
  }
  return { ok: true, url: v.url.toString(), host: v.host, cadenceHours: cadence, webhookUrl: webhook };
}

// Redacted alert payload: summary only. No evidence, no report body,
// no tokens, no query strings (target URL is origin+path).
export function webhookPayload({ monitor, report, diff, firstRun, generatedAt, alerts = [], snapshot = null, subdomainDiff = null }) {
  let safeUrl = monitor.url;
  try { const u = new URL(monitor.url); safeUrl = `${u.origin}${u.pathname}`; } catch { /* keep */ }
  const brief = (f) => ({
    title: redactSecrets(String(f.title || "")).slice(0, 200),
    severity: f.severity, confidence: f.confidence, checkId: f.checkId,
  });
  const briefAlert = (a) => ({
    type: a.type, severity: a.severity, subject: a.subject || null,
    title: redactSecrets(String(a.title || "")).slice(0, 200),
    detail: redactSecrets(String(a.detail || "")).slice(0, 300),
  });
  const tls = report?.profile?.tls;
  return {
    event: "bugfinder-creed.monitor.diff",
    payloadVersion: 2,
    monitorId: monitor.id,
    host: monitor.host,
    url: safeUrl,
    scanId: report?.id || null,
    firstRun: Boolean(firstRun),
    counts: diff?.counts || { new: 0, fixed: 0, stillOpen: 0, changed: 0 },
    newFindings: (diff?.new || []).map(brief),
    noLongerObserved: (diff?.fixed || []).map(brief),
    changedFindings: (diff?.changed || []).map(brief),
    // Phase 6C alerts v2: types + redacted summaries only.
    alerts: (alerts || []).map(briefAlert),
    subdomain: snapshot ? {
      source: snapshot.source || null, partial: Boolean(snapshot.partial),
      counts: snapshot.counts || null,
      newSubdomains: subdomainDiff?.newSubdomains || [],
      disappeared: subdomainDiff?.disappeared || [],
      newlyDangling: (subdomainDiff?.newlyDangling || []).map((d) => ({ name: d.name, cname: d.cname, service: d.service })),
    } : null,
    cert: tls ? { daysToExpiry: tls.daysToExpiry ?? null, validTo: tls.validTo || null } : null,
    note: "\"Fixed\" means not observed in the newer passive scan, not proof of remediation. Full report is private-by-link in the app; it is never sent to webhooks.",
    generatedAt,
  };
}

// Default webhook delivery: SSRF-policy checked (validate + resolve),
// https only, redirects NOT followed, 5s timeout, identifying UA.
// Returns { delivered, status? , error? } — never throws.
export async function deliverWebhook(webhookUrl, payload, fetchImpl = fetch) {
  const v = validateTargetUrl(webhookUrl);
  if (!v.ok || v.url.protocol !== "https:")
    return { delivered: false, error: "webhook URL blocked by policy" };
  try {
    await resolveAndValidate(v.host);
    const res = await fetchImpl(v.url.toString(), {
      method: "POST", redirect: "manual",
      headers: { "content-type": "application/json", "user-agent": USER_AGENT },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(5000),
    });
    try { await res.body?.cancel(); } catch { /* ignore */ }
    return { delivered: res.status >= 200 && res.status < 300, status: res.status };
  } catch (e) {
    return { delivered: false, error: e?.name || "Error" };
  }
}

// ---- Default Neon-backed store -------------------------------------
let monitorSchemaReady = null;
async function ensureMonitorSchema(db) {
  if (!monitorSchemaReady) {
    monitorSchemaReady = (async () => {
      await db`CREATE TABLE IF NOT EXISTS monitors (
        id text PRIMARY KEY,
        host text NOT NULL,
        url text NOT NULL,
        token_hash text NOT NULL,
        cadence_hours integer NOT NULL DEFAULT 24,
        last_scan_id text,
        last_run_at timestamptz,
        created_at timestamptz NOT NULL DEFAULT now(),
        active boolean NOT NULL DEFAULT true,
        webhook_url text,
        last_diff jsonb,
        creator_ip_hash text,
        subdomain_snapshot jsonb,
        alert_history jsonb
      )`;
      // Phase 6C columns for deployments created before they existed.
      await db`ALTER TABLE monitors ADD COLUMN IF NOT EXISTS subdomain_snapshot jsonb`;
      await db`ALTER TABLE monitors ADD COLUMN IF NOT EXISTS alert_history jsonb`;
      await db`CREATE INDEX IF NOT EXISTS monitors_due_idx ON monitors (active, last_run_at)`;
      await db`CREATE INDEX IF NOT EXISTS monitors_creator_idx ON monitors (creator_ip_hash, created_at DESC)`;
    })();
    monitorSchemaReady.catch(() => { monitorSchemaReady = null; });
  }
  return monitorSchemaReady;
}

function neonMonitorStore() {
  const db = getDb();
  if (!db) return null;
  return {
    async countCreatedByIpSince(ipHash, sinceIso) {
      await ensureMonitorSchema(db);
      const rows = await db`SELECT count(*)::int AS n FROM monitors
        WHERE creator_ip_hash = ${ipHash} AND created_at >= ${sinceIso}`;
      return rows[0].n;
    },
    async insertMonitor(row) {
      await ensureMonitorSchema(db);
      await db`INSERT INTO monitors
        (id, host, url, token_hash, cadence_hours, active, webhook_url, creator_ip_hash)
        VALUES (${row.id}, ${row.host}, ${row.url}, ${row.token_hash},
                ${row.cadence_hours}, true, ${row.webhook_url}, ${row.creator_ip_hash})`;
      const rows = await db`SELECT * FROM monitors WHERE id = ${row.id} LIMIT 1`;
      return rows[0];
    },
    async getMonitor(id) {
      await ensureMonitorSchema(db);
      const rows = await db`SELECT * FROM monitors WHERE id = ${id} LIMIT 1`;
      return rows[0] || null;
    },
    async updateMonitor(id, patch) {
      await ensureMonitorSchema(db);
      if ("last_scan_id" in patch || "last_run_at" in patch || "last_diff" in patch
          || "subdomain_snapshot" in patch || "alert_history" in patch) {
        await db`UPDATE monitors SET
          last_scan_id = ${patch.last_scan_id ?? null},
          last_run_at = ${patch.last_run_at ?? null},
          last_diff = ${patch.last_diff ? JSON.stringify(patch.last_diff) : null}::jsonb,
          subdomain_snapshot = ${patch.subdomain_snapshot ? JSON.stringify(patch.subdomain_snapshot) : null}::jsonb,
          alert_history = ${patch.alert_history ? JSON.stringify(patch.alert_history) : null}::jsonb
          WHERE id = ${id}`;
      }
      if ("active" in patch)
        await db`UPDATE monitors SET active = ${Boolean(patch.active)} WHERE id = ${id}`;
      const rows = await db`SELECT * FROM monitors WHERE id = ${id} LIMIT 1`;
      return rows[0] || null;
    },
    async deleteMonitor(id) {
      await ensureMonitorSchema(db);
      await db`DELETE FROM monitors WHERE id = ${id}`;
    },
    async listDueMonitors(nowIso, limit = 20) {
      await ensureMonitorSchema(db);
      // Cadence arithmetic in JS (isDue) — fetch active rows oldest-first
      // and filter, so per-monitor cadence is honoured exactly.
      const rows = await db`SELECT * FROM monitors WHERE active = true
        ORDER BY last_run_at ASC NULLS FIRST LIMIT ${limit * 5}`;
      const now = Date.parse(nowIso);
      return rows.filter((r) => isDue(r, now)).slice(0, limit);
    },
  };
}

// ---- Service (injectable for tests) --------------------------------
export function createMonitorService(deps = {}) {
  const store = deps.store !== undefined ? deps.store : neonMonitorStore();
  const scanFn = deps.scanFn || runTier1Scan;
  const saveScanFn = deps.saveScanFn || saveScan;
  const getScanFn = deps.getScanFn || getScan;
  const webhookFn = deps.webhookFn || deliverWebhook;
  const snapshotFn = deps.snapshotFn || buildSubdomainSnapshot;
  const auditFn = deps.auditFn || audit;
  const nowFn = deps.nowFn || (() => Date.now());

  async function createMonitor(input, { ip = "local", requestId = null } = {}) {
    if (!store) return NO_DB;
    const v = validateMonitorInput(input || {});
    if (!v.ok) return v;
    try {
      const ipHash = hashIp(ip);
      const since = new Date(nowFn() - 24 * 3600_000).toISOString();
      const created = await store.countCreatedByIpSince(ipHash, since);
      if (created >= MAX_MONITORS_PER_IP_PER_DAY)
        return { ok: false, status: 429, error: `Rate limit: ${MAX_MONITORS_PER_IP_PER_DAY} monitors/day per IP.`, rateLimit: { limit: MAX_MONITORS_PER_IP_PER_DAY, remaining: 0, resetSeconds: 24 * 3600 } };
      const id = randomBytes(12).toString("hex");
      const token = generateToken();
      const row = await store.insertMonitor({
        id, host: v.host, url: v.url, token_hash: hashToken(token),
        cadence_hours: v.cadenceHours, webhook_url: v.webhookUrl,
        creator_ip_hash: ipHash,
      });
      await auditFn(v.host, "monitor.create",
        `monitor ${id} cadence=${v.cadenceHours}h webhook=${v.webhookUrl ? "yes" : "no"}${requestId ? ` req=${requestId}` : ""}`);
      return {
        ok: true, status: 201, id, host: v.host, url: v.url,
        cadenceHours: v.cadenceHours, webhookConfigured: Boolean(v.webhookUrl),
        // Shown exactly once; only the hash is stored.
        manageToken: token,
        note: "Save this manage token now — it is shown once and required to run or delete this monitor. Only its hash is stored.",
        monitor: publicMonitor(row, nowFn()),
        rateLimit: { limit: MAX_MONITORS_PER_IP_PER_DAY, remaining: MAX_MONITORS_PER_IP_PER_DAY - created - 1, resetSeconds: 24 * 3600 },
      };
    } catch (e) {
      console.error("monitor create failed:", e?.name || "Error");
      return { ok: false, status: 502, error: "Monitor storage is unavailable right now. Try again in a moment." };
    }
  }

  async function getMonitorStatus(id) {
    if (!store) return NO_DB;
    if (typeof id !== "string" || !MONITOR_ID_RE.test(id))
      return { ok: false, status: 400, error: "Invalid monitor id." };
    try {
      const row = await store.getMonitor(id);
      if (!row) return { ok: false, status: 404, error: "Monitor not found." };
      return { ok: true, monitor: publicMonitor(row, nowFn()) };
    } catch (e) {
      console.error("monitor status failed:", e?.name || "Error");
      return { ok: false, status: 502, error: "Monitor storage is unavailable right now." };
    }
  }

  // auth: { token } manage token, or { cron: true } already verified by
  // the caller against BFC_CRON_SECRET. Unknown id and wrong token get
  // the same 403 — no oracle.
  async function authorize(id, auth) {
    const row = typeof id === "string" && MONITOR_ID_RE.test(id)
      ? await store.getMonitor(id) : null;
    if (!row) return { row: null, authorized: false };
    if (auth?.cron === true) return { row, authorized: true };
    const token = typeof auth?.token === "string" ? auth.token.trim().toLowerCase() : "";
    return { row, authorized: Boolean(token) && tokenMatchesHash(token, row.token_hash) };
  }

  async function runMonitor(id, auth, { requestId = null } = {}) {
    if (!store) return NO_DB;
    try {
      const { row, authorized } = await authorize(id, auth);
      if (!authorized)
        return { ok: false, status: 403, error: "Running a monitor requires its manage token (or the operator cron secret)." };
      if (!row.active)
        return { ok: false, status: 409, error: "Monitor is inactive." };
      const now = nowFn();
      // Cadence gate: first run always allowed; later runs only once
      // the cadence has elapsed (min 24h), cron and manual alike.
      if (row.last_run_at && !isDue(row, now)) {
        const next = nextRunAt(row);
        return {
          ok: false, status: 429,
          error: `Monitor cadence is ${row.cadence_hours}h; next run allowed at ${next}.`,
          nextRunAt: next,
          rateLimit: { limit: 1, remaining: 0, resetSeconds: Math.max(0, (Date.parse(next) - now) / 1000) },
        };
      }
      const previous = row.last_scan_id ? await getScanFn(row.last_scan_id) : null;
      const report = await scanFn(row.url);
      // Phase 6C: subdomain snapshot stored with the scan report and
      // on the monitor row; alerts diff it against the previous run.
      const generatedAt = new Date(now).toISOString();
      const snapshot = await snapshotFn(report, { capturedAt: generatedAt });
      report.subdomainSnapshot = snapshot;
      const previousSnapshot = previous?.subdomainSnapshot || row.subdomain_snapshot || null;
      const saved = await saveScanFn(report);
      const diff = previous ? buildScanDiff(previous, report) : null;
      const { alerts, subdomainDiff } = buildMonitorAlerts({
        report, diff, previousSnapshot, snapshot, generatedAt,
      });
      const alertHistory = mergeAlertHistory(row.alert_history, alerts);
      const summary = diff
        ? { counts: diff.counts, previousScanId: diff.previousScanId, previousStartedAt: diff.previousStartedAt, note: diff.note }
        : { counts: { new: 0, fixed: 0, stillOpen: 0, changed: 0 }, firstRun: true, note: "First monitor run — no previous scan to diff against." };
      summary.subdomain = {
        counts: snapshot.counts, partial: snapshot.partial,
        newSubdomains: subdomainDiff.newSubdomains,
        disappeared: subdomainDiff.disappeared,
        newlyDangling: subdomainDiff.newlyDangling,
      };
      summary.alerts = alerts.map((a) => ({ type: a.type, severity: a.severity, title: a.title, subject: a.subject }));
      const updated = await store.updateMonitor(row.id, {
        last_scan_id: report.id,
        last_run_at: generatedAt,
        last_diff: summary,
        subdomain_snapshot: snapshot,
        alert_history: alertHistory,
      });
      let webhook = null;
      if (row.webhook_url) {
        webhook = await webhookFn(row.webhook_url, webhookPayload({
          monitor: row, report, diff, firstRun: !previous,
          generatedAt, alerts, snapshot, subdomainDiff,
        }));
      }
      await auditFn(row.host, "monitor.run",
        `monitor ${row.id} scan=${report.id} persisted=${Boolean(saved?.persisted)} new=${summary.counts.new} fixed=${summary.counts.fixed} alerts=${alerts.length} subdomains=${snapshot.counts.total} webhook=${webhook ? (webhook.delivered ? "delivered" : "failed") : "none"}${requestId ? ` req=${requestId}` : ""}`);
      return {
        ok: true, id: row.id, host: row.host, scanId: report.id,
        persisted: Boolean(saved?.persisted), firstRun: !previous,
        counts: summary.counts, diff: summary,
        alerts, subdomainSnapshot: snapshot, subdomainDiff,
        webhook, monitor: publicMonitor(updated, now),
      };
    } catch (e) {
      console.error("monitor run failed:", e?.name || "Error");
      return { ok: false, status: e.status || 502, error: e.status ? e.message : "Monitor run failed. Try again in a moment." };
    }
  }

  async function deleteMonitor(id, auth, { requestId = null } = {}) {
    if (!store) return NO_DB;
    try {
      const { row, authorized } = await authorize(id, auth);
      if (!authorized)
        return { ok: false, status: 403, error: "Deleting a monitor requires its manage token." };
      await store.deleteMonitor(row.id);
      await auditFn(row.host, "monitor.delete",
        `monitor ${row.id} deleted by token holder${requestId ? ` req=${requestId}` : ""}`);
      return { ok: true, id: row.id, host: row.host, deleted: true };
    } catch (e) {
      console.error("monitor delete failed:", e?.name || "Error");
      return { ok: false, status: 502, error: "Monitor storage is unavailable right now." };
    }
  }

  // Cron entry: run every due monitor (bounded). One failure never
  // blocks the rest; results are counts only.
  async function runDueMonitors({ limit = 20, requestId = null } = {}) {
    if (!store) return NO_DB;
    const due = await store.listDueMonitors(new Date(nowFn()).toISOString(), limit);
    const results = [];
    for (const row of due) {
      const r = await runMonitor(row.id, { cron: true }, { requestId });
      results.push(r.ok
        ? { id: row.id, host: row.host, ok: true, scanId: r.scanId, counts: r.counts, alerts: (r.alerts || []).map((a) => a.type) }
        : { id: row.id, host: row.host, ok: false, error: r.error });
    }
    return { ok: true, due: due.length, ran: results.filter((r) => r.ok).length, results };
  }

  return { createMonitor, getMonitorStatus, runMonitor, deleteMonitor, runDueMonitors };
}

// Default singleton for API routes (store resolved lazily per call so a
// missing DATABASE_URL degrades to the honest 503, never a crash).
export function monitorService() {
  return createMonitorService();
}
