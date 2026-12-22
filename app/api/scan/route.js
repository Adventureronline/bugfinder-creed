import { runTier1Scan } from "../../../lib/scan.js";
import { saveScan } from "../../../lib/store.js";
import { apiJson, requestId, clientIp, rateLimitInfo } from "../../../lib/api-helpers.js";
export const runtime = "nodejs";
export const maxDuration = 60;
// In-memory per-IP quota (durable quotas + Turnstile land with slice 3).
const hits = new Map();
export async function POST(req) {
  const rid = requestId(req);
  const ip = clientIp(req);
  const now = Date.now();
  const recent = (hits.get(ip) || []).filter((t) => now - t < 3600_000);
  if (recent.length >= 10) return apiJson({ error: "Rate limit: 10 scans/hour per IP in this slice. Try again later." }, { status: 429, requestId: rid, rateLimit: rateLimitInfo(recent, 10, 3600_000, now) });
  recent.push(now); hits.set(ip, recent);
  const rl = rateLimitInfo(recent, 10, 3600_000, now);
  let body; try { body = await req.json(); } catch { return apiJson({ error: "Invalid JSON." }, { status: 400, requestId: rid, rateLimit: rl }); }
  try {
    const report = await runTier1Scan(body.url);
    // Persistence is best-effort: no DATABASE_URL (or a DB outage) means
    // the report lives only in the visitor's browser, exactly as slice 1.
    const saved = await saveScan(report);
    return apiJson({
      ...report,
      persisted: saved.persisted,
      diff: saved.diff,
      firstRecorded: saved.firstRecorded,
      ...(saved.persisted ? {} : { persistenceNote: saved.reason === "not-configured"
        ? "Server persistence is not configured; this report is stored only in your browser."
        : "This report could not be saved server-side; it is stored only in your browser." }),
    }, { requestId: rid, rateLimit: rl });
  } catch (e) {
    return apiJson({ error: e.message || "Scan failed." }, { status: e.status || 502, requestId: rid, rateLimit: rl });
  }
}
