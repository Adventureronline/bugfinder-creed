import { verifyCanaryToken, hashCanaryToken, hashSourceIp, canaryConfigured } from "../../../../lib/canary.js";
import { recordCanaryHit, canaryStoreConfigured } from "../../../../lib/canary-store.js";
import { clientIp } from "../../../../lib/api-helpers.js";
export const runtime = "nodejs";
export const dynamic = "force-dynamic";
// Blind-SSRF canary hit endpoint (Phase 3B). A target server fetching
// this URL proves it dereferences attacker-supplied URLs. Returns a
// fixed "ok" text only — no data, no redirect, nothing to exfiltrate
// to. Unsigned/expired tokens are rejected; only hashes are stored.
export async function GET(req, { params }) {
  if (!canaryConfigured() || !canaryStoreConfigured())
    return new Response("canary not configured", { status: 503 });
  const { token } = await params;
  const secret = process.env.BFC_CANARY_SECRET;
  const verdict = verifyCanaryToken(token, secret);
  if (!verdict.ok)
    return new Response(verdict.expired ? "canary expired" : "invalid canary", { status: 404 });
  await recordCanaryHit({
    tokenHash: hashCanaryToken(token),
    expiresAt: verdict.expiresAt,
    sourceIpHash: hashSourceIp(clientIp(req), secret),
  });
  return new Response("ok", {
    status: 200,
    headers: { "content-type": "text/plain", "cache-control": "no-store" },
  });
}
