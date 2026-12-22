import { decideScope } from "../../../../lib/scope.js";
import { latestVerification, effectiveStatus, audit, verificationConfigured } from "../../../../lib/verify.js";
export const runtime = "nodejs";
export const maxDuration = 30;
// The gate Tier 2 will call before every active check. Deny-by-default;
// every decision is audit-logged (host + path + reasons, never query
// strings or tokens).
export async function POST(req) {
  let body; try { body = await req.json(); } catch { return Response.json({ error: "Invalid JSON." }, { status: 400 }); }
  if (!verificationConfigured())
    return Response.json({ error: "Scope checks need server persistence (DATABASE_URL), which is not configured on this deployment. Tier 1 scanning is unaffected." }, { status: 503 });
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
      return Response.json({ error: "Scope storage is unavailable right now; Tier 2 stays denied." }, { status: 502 });
    }
  }
  const decision = decideScope(body.url, verification);
  await audit(decision.host, "scope.decision",
    `${decision.allowed ? "allowed" : "denied"} path=${decision.path || "-"} reasons=${decision.reasons.join(" | ")}`);
  return Response.json(decision);
}
