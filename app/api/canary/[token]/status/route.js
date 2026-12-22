import { verifyCanaryToken, hashCanaryToken, canaryConfigured } from "../../../../../lib/canary.js";
import { getCanaryStatus, canaryStoreConfigured } from "../../../../../lib/canary-store.js";
import { apiJson, requestId } from "../../../../../lib/api-helpers.js";
export const runtime = "nodejs";
export const dynamic = "force-dynamic";
// Poll a canary token (Phase 3B). Possession of the signed token is
// the credential; the response carries hit metadata only (no IP,
// no headers, nothing about the fetching server beyond timing).
export async function GET(req, { params }) {
  const rid = requestId(req);
  if (!canaryConfigured() || !canaryStoreConfigured())
    return apiJson({ error: "Blind-SSRF canary is not configured on this deployment." },
      { status: 503, requestId: rid });
  const { token } = await params;
  const verdict = verifyCanaryToken(token, process.env.BFC_CANARY_SECRET);
  if (!verdict.ok)
    return apiJson({ error: verdict.expired ? "Canary token expired." : "Invalid canary token." },
      { status: 404, requestId: rid });
  const status = await getCanaryStatus(hashCanaryToken(token));
  if (!status)
    return apiJson({ error: "Canary status unavailable." }, { status: 502, requestId: rid });
  return apiJson({ ...status, expiresAt: verdict.expiresAt }, { requestId: rid });
}
