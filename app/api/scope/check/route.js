import { decideScope } from "../../../../lib/scope.js";
import { latestVerification, effectiveStatus, audit, verificationConfigured } from "../../../../lib/verify.js";
import { apiJson, requestId } from "../../../../lib/api-helpers.js";
export const runtime = "nodejs";
export const maxDuration = 30;
// The gate Tier 2 will call before every active check. Deny-by-default;
// every decision is audit-logged (host + path + reasons, never query
// strings or tokens).
export async function POST(req) {
  const rid = requestId(req);
  let body; try { body = await req.json(); } catch { return apiJson({ error: "Invalid JSON." }, { status: 400, requestId: rid }); }
  if (!verificationConfigured())
    return apiJson({ error: "Scope checks need server persistence (DATABASE_URL), which is not configured on this deployment. Tier 1 scanning is unaffected." }, { status: 503, requestId: rid });
  // First pass without verification to learn the exact host, then look up
  // that host's latest verification row and decide for real.
  const probe = decideScope(body.url, null);
  let verification = null;
  if (probe.host) {
    try {
      const row = await latestVerification(probe.host);
      if (row) verification = { host: row.host, status: effectiveStatus(row), expiresAt: row.expires_at };
    } catch (e) {
      console.error("scope lookup failed:", e?.name || "Error");
      return apiJson({ error: "Scope storage is unavailable right now; Tier 2 stays denied." }, { status: 502, requestId: rid });
    }
  }
  const decision = decideScope(body.url, verification);
  await audit(decision.host, "scope.decision",
    `${decision.allowed ? "allowed" : "denied"} path=${decision.path || "-"} req=${rid} reasons=${decision.reasons.join(" | ")}`);
  return apiJson(decision, { requestId: rid });
}
