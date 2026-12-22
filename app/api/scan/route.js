import { runTier1Scan } from "../../../lib/scan.js";
export const runtime = "nodejs";
export const maxDuration = 60;
// In-memory per-IP quota (slice 1; durable quotas + Turnstile land with persistence).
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
    return Response.json(report);
  } catch (e) {
    return Response.json({ error: e.message || "Scan failed." }, { status: e.status || 502 });
  }
}
