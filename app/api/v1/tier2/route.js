import { runTier2 } from "../../../../lib/tier2.js";
import { decideScope } from "../../../../lib/scope.js";
import { latestVerification, effectiveStatus, audit, verificationConfigured } from "../../../../lib/verify.js";
import { saveTier2Scan } from "../../../../lib/store.js";
import { requireApiKey, summarizeScanResult } from "../../../../lib/developer-api.js";
import { apiJson, requestId } from "../../../../lib/api-helpers.js";
export const runtime = "nodejs";
export const maxDuration = 120;
// Developer API v1 Tier 2 (Phase 3C). An API key authenticates the
// caller and meters quota — it NEVER widens scope: the same
// ownership-verified exact-host gate as POST /api/tier2 decides,
// re-checked per request inside the engine. Advanced options
// (HAR/OpenAPI seeds, IDOR accounts, opt-in checks) stay on the web
// UI / self-hosted runner where credential handling is explicit.
const hostCooldown = new Map();
export async function POST(req) {
  const rid = requestId(req);
  const gate = await requireApiKey(req, { requestId: rid });
  if (!gate.ok) return gate.response;
  let body; try { body = await req.json(); } catch {
    return apiJson({ error: "Invalid JSON." }, { status: 400, requestId: rid, rateLimit: gate.auth.rateLimit });
  }
  if (!verificationConfigured())
    return apiJson({ error: "Tier 2 needs server persistence (DATABASE_URL) for the ownership-verification store, which is not configured on this deployment. Tier 1 scanning is unaffected." },
      { status: 503, requestId: rid, rateLimit: gate.auth.rateLimit });

  const probe = decideScope(body?.url, null);
  let verification = null;
  if (probe.host) {
    try {
      const row = await latestVerification(probe.host);
      if (row) verification = { host: row.host, status: effectiveStatus(row), expiresAt: row.expires_at };
    } catch (e) {
      console.error("v1 tier2 scope lookup failed:", e?.name || "Error");
      return apiJson({ error: "Scope storage is unavailable right now; Tier 2 stays denied." },
        { status: 502, requestId: rid, rateLimit: gate.auth.rateLimit });
    }
  }
  const decision = decideScope(body?.url, verification);
  if (!decision.allowed) {
    await audit(decision.host, "tier2.denied",
      `via=v1 path=${decision.path || "-"} req=${rid} reasons=${decision.reasons.join(" | ")}`);
    return apiJson(
      { error: "Tier 2 denied by scope gate. Verify ownership at /verify first.", reasons: decision.reasons, host: decision.host },
      { status: 403, requestId: rid, rateLimit: gate.auth.rateLimit });
  }
  const now = Date.now();
  const lastRun = hostCooldown.get(decision.host) || 0;
  if (now - lastRun < 600_000)
    return apiJson({ error: `Per-host cooldown: Tier 2 for ${decision.host} ran recently; wait 10 minutes between active runs.` },
      { status: 429, requestId: rid, rateLimit: { limit: 1, remaining: 0, resetSeconds: Math.max(0, (600_000 - (now - lastRun)) / 1000) } });

  // Quota is consumed only once the gate has allowed the run, so
  // denied probes never burn a caller's daily allowance.
  const quota = await gate.service.consumeQuota(gate.auth.keyRow);
  if (!quota.ok)
    return apiJson({ error: quota.error }, { status: quota.status || 429, requestId: rid, rateLimit: quota.rateLimit || null });
  hostCooldown.set(decision.host, now);
  const planner = ["agent", "baseline"].includes(body?.planner) ? body.planner : undefined;
  try {
    const report = await runTier2(body.url, { verification, auditFn: audit, planner });
    const saved = await saveTier2Scan(report);
    const persisted = Boolean(saved.persisted);
    return apiJson({
      ...report,
      persisted,
      summary: summarizeScanResult({ ...report, persisted }, {
        reportPath: persisted ? `/tier2/${report.id}` : null,
      }),
      ...(persisted ? {} : { persistenceNote: "This Tier 2 report could not be saved server-side; it is returned here only." }),
    }, { requestId: rid, rateLimit: quota.rateLimit });
  } catch (e) {
    if (e.status === 400 || e.status === 403)
      return apiJson({ error: e.message, reasons: e.reasons || [] },
        { status: e.status, requestId: rid, rateLimit: quota.rateLimit });
    console.error("v1 tier2 run failed:", e?.name || "Error");
    return apiJson({ error: "Tier 2 run failed. Try again in a moment." },
      { status: 502, requestId: rid, rateLimit: quota.rateLimit });
  }
}
