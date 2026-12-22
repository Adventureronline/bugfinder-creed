import { runTier1Scan } from "../../../lib/scan.js";
import { saveScan } from "../../../lib/store.js";
export const runtime = "nodejs";
export const maxDuration = 60;
// In-memory per-IP quota (durable quotas + Turnstile land with slice 3).
const hits = new Map();
export async function POST(req) {
  const ip = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "local";
  const now = Date.now();
  const recent = (hits.get(ip) || []).filter((t) => now - t < 3600_000);
  if (recent.length >= 10) return Response.json({ error: "Rate limit: 10 scans/hour per IP in this slice. Try again later." }, { status: 429 });
  recent.push(now); hits.set(ip, recent);
  let body; try { body = await req.json(); } catch { return Response.json({ error: "Invalid JSON." }, { status: 400 }); }
  try {
    const report = await runTier1Scan(body.url);
    // Persistence is best-effort: no DATABASE_URL (or a DB outage) means
    // the report lives only in the visitor's browser, exactly as slice 1.
    const saved = await saveScan(report);
    return Response.json({
      ...report,
      persisted: saved.persisted,
      diff: saved.diff,
      firstRecorded: saved.firstRecorded,
      ...(saved.persisted ? {} : { persistenceNote: saved.reason === "not-configured"
        ? "Server persistence is not configured; this report is stored only in your browser."
        : "This report could not be saved server-side; it is stored only in your browser." }),
    });
  } catch (e) {
    return Response.json({ error: e.message || "Scan failed." }, { status: e.status || 502 });
  }
}
