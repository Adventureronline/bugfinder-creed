import { monitorService } from "../../../lib/monitors.js";
import { apiJson, requestId, clientIp } from "../../../lib/api-helpers.js";
export const runtime = "nodejs";
export const maxDuration = 30;
// Create a Tier 1 monitor (Phase 2C). Returns the manage token exactly
// once; only its hash is stored. Cap: 5 monitors/day/IP (DB-counted).
export async function POST(req) {
  const rid = requestId(req);
  let body; try { body = await req.json(); } catch { return apiJson({ error: "Invalid JSON." }, { status: 400, requestId: rid }); }
  const r = await monitorService().createMonitor(
    { url: body.url, cadenceHours: body.cadenceHours, webhookUrl: body.webhookUrl },
    { ip: clientIp(req), requestId: rid });
  if (!r.ok) return apiJson({ error: r.error }, { status: r.status || 502, requestId: rid, rateLimit: r.rateLimit || null });
  const { ok, status, rateLimit, ...payload } = r;
  return apiJson(payload, { status: status || 201, requestId: rid, rateLimit });
}
