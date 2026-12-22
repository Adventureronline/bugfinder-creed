import { validateVerifyHost } from "../../../../lib/scope.js";
import { startVerification } from "../../../../lib/verify.js";
export const runtime = "nodejs";
export const maxDuration = 30;
// Light per-IP cap; pending-per-host cap lives in lib/verify.js.
const hits = new Map();
export async function POST(req) {
  const ip = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "local";
  const now = Date.now();
  const recent = (hits.get(ip) || []).filter((t) => now - t < 3600_000);
  if (recent.length >= 20) return Response.json({ error: "Rate limit: 20 verification starts/hour per IP." }, { status: 429 });
  recent.push(now); hits.set(ip, recent);
  let body; try { body = await req.json(); } catch { return Response.json({ error: "Invalid JSON." }, { status: 400 }); }
  const v = validateVerifyHost(body.host);
  if (!v.ok) return Response.json({ error: v.error }, { status: 400 });
  const r = await startVerification(v.host);
  if (!r.ok) return Response.json({ error: r.error }, { status: r.status || 502 });
  // Token is returned exactly once, here. Only its hash is stored.
  return Response.json({ id: r.id, host: r.host, token: r.token, expiresAt: r.expiresAt, instructions: r.instructions });
}
