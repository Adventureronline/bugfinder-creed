import { monitorService } from "../../../../../lib/monitors.js";
import { apiJson, requestId, bearerToken, secretEquals } from "../../../../../lib/api-helpers.js";
export const runtime = "nodejs";
export const maxDuration = 120;
// Run one monitor now: manage token, or the operator cron secret
// (x-cron-secret header, only honoured when BFC_CRON_SECRET is set).
// Cadence gate (>=24h between runs, first run exempt) lives in
// lib/monitors.js and applies to both.
export async function POST(req, { params }) {
  const rid = requestId(req);
  const { id } = await params;
  let body = {};
  try { body = await req.json(); } catch { /* header-only auth is fine */ }
  const cronSecret = process.env.BFC_CRON_SECRET;
  const cron = Boolean(cronSecret) &&
    secretEquals(req.headers.get("x-cron-secret") || "", cronSecret);
  const token = bearerToken(req) || req.headers.get("x-monitor-token") || body.token;
  const r = await monitorService().runMonitor(id, { token, cron }, { requestId: rid });
  if (!r.ok)
    return apiJson({ error: r.error, ...(r.nextRunAt ? { nextRunAt: r.nextRunAt } : {}) },
      { status: r.status || 502, requestId: rid, rateLimit: r.rateLimit || null });
  const { ok, ...payload } = r;
  return apiJson(payload, { requestId: rid });
}
