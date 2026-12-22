import { monitorService } from "../../../../lib/monitors.js";
import { apiJson, requestId, secretEquals } from "../../../../lib/api-helpers.js";
export const runtime = "nodejs";
export const maxDuration = 120;
// Daily Vercel Cron target (see vercel.json). Vercel sends
// Authorization: Bearer <CRON_SECRET>; we require the operator to set
// BFC_CRON_SECRET (and CRON_SECRET to the same value) in Vercel env.
// Without BFC_CRON_SECRET this endpoint 503s honestly — scheduled
// monitoring is simply off, manual monitor runs still work.
export async function GET(req) {
  const rid = requestId(req);
  const secret = process.env.BFC_CRON_SECRET;
  if (!secret)
    return apiJson({
      error: "Scheduled monitoring is not configured: set BFC_CRON_SECRET (and CRON_SECRET to the same value) in the Vercel project environment, then redeploy. Manual monitor runs are unaffected.",
    }, { status: 503, requestId: rid });
  const provided = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "")
    || req.headers.get("x-cron-secret") || "";
  if (!secretEquals(provided, secret))
    return apiJson({ error: "Unauthorized." }, { status: 401, requestId: rid });
  const r = await monitorService().runDueMonitors({ limit: 10, requestId: rid });
  if (!r.ok) return apiJson({ error: r.error }, { status: r.status || 502, requestId: rid });
  return apiJson({ due: r.due, ran: r.ran, results: r.results }, { requestId: rid });
}
