import { validateVerifyHost } from "../../../../lib/scope.js";
import { startVerification } from "../../../../lib/verify.js";
import { apiJson, requestId, clientIp, rateLimitInfo } from "../../../../lib/api-helpers.js";
export const runtime = "nodejs";
export const maxDuration = 30;
// Light per-IP cap; pending-per-host cap lives in lib/verify.js.
const hits = new Map();
export async function POST(req) {
  const rid = requestId(req);
  const ip = clientIp(req);
  const now = Date.now();
  const recent = (hits.get(ip) || []).filter((t) => now - t < 3600_000);
  if (recent.length >= 20) return apiJson({ error: "Rate limit: 20 verification starts/hour per IP." }, { status: 429, requestId: rid, rateLimit: rateLimitInfo(recent, 20, 3600_000, now) });
  recent.push(now); hits.set(ip, recent);
  const rl = rateLimitInfo(recent, 20, 3600_000, now);
  let body; try { body = await req.json(); } catch { return apiJson({ error: "Invalid JSON." }, { status: 400, requestId: rid, rateLimit: rl }); }
  const v = validateVerifyHost(body.host);
  if (!v.ok) return apiJson({ error: v.error }, { status: 400, requestId: rid, rateLimit: rl });
  const r = await startVerification(v.host);
  if (!r.ok) return apiJson({ error: r.error }, { status: r.status || 502, requestId: rid, rateLimit: rl });
  // Token is returned exactly once, here. Only its hash is stored.
  return apiJson({ id: r.id, host: r.host, token: r.token, expiresAt: r.expiresAt, instructions: r.instructions }, { requestId: rid, rateLimit: rl });
}
