import { mintCanaryToken, canaryConfigured } from "../../../../lib/canary.js";
import { canaryStoreConfigured } from "../../../../lib/canary-store.js";
import { apiJson, requestId, clientIp, rateLimitInfo } from "../../../../lib/api-helpers.js";
export const runtime = "nodejs";
export const dynamic = "force-dynamic";
// Mint a blind-SSRF canary token (Phase 3B) for the Tier 2 engine /
// self-hosted runner. Rate-limited per IP; the token is returned
// only to its creator and expires in 1 hour.
const ipHits = new Map();
export async function POST(req) {
  const rid = requestId(req);
  if (!canaryConfigured() || !canaryStoreConfigured())
    return apiJson({ error: "Blind-SSRF canary is not configured on this deployment (needs BFC_CANARY_SECRET + DATABASE_URL)." },
      { status: 503, requestId: rid });
  const ip = clientIp(req);
  const now = Date.now();
  const recent = (ipHits.get(ip) || []).filter((t) => now - t < 3600_000);
  if (recent.length >= 30)
    return apiJson({ error: "Rate limit: 30 canary tokens/hour per IP." },
      { status: 429, requestId: rid, rateLimit: rateLimitInfo(recent, 30, 3600_000, now) });
  recent.push(now); ipHits.set(ip, recent);
  const { token, expiresAt } = mintCanaryToken(process.env.BFC_CANARY_SECRET, now);
  const origin = new URL(req.url).origin;
  return apiJson({ token, url: `${origin}/api/canary/${token}`, expiresAt },
    { requestId: rid, rateLimit: rateLimitInfo(recent, 30, 3600_000, now) });
}
