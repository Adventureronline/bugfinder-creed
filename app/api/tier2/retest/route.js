import { runTier2 } from "../../../../lib/tier2.js";
import { decideScope } from "../../../../lib/scope.js";
import { latestVerification, effectiveStatus, audit, verificationConfigured } from "../../../../lib/verify.js";
import { getTier2Scan, saveTier2Scan, isValidScanId } from "../../../../lib/store.js";
import { parseAuthHeaders } from "../../../../lib/auth-headers.js";
import { apiJson, requestId, clientIp } from "../../../../lib/api-helpers.js";
import {
  decideFixState, retestTypeFor, createFixVerifyService, dbFixVerifyStore,
} from "../../../../lib/fix-verify.js";
export const runtime = "nodejs";
export const maxDuration = 120;
// Phase 7A single-finding retest: re-runs ONLY the mapped check
// against the still-verified host, then records the fix-verification
// verdict. Timeout/gone-route/check-not-run => inconclusive, never
// fixed. Opt-in check configs/auth must be supplied again (never
// stored). Rate limit 6/hour/IP (in-memory per instance).
const ipHits = new Map();
export async function POST(req) {
  const rid = requestId(req);
  let body; try { body = await req.json(); }
  catch { return apiJson({ error: "Invalid JSON." }, { status: 400, requestId: rid }); }
  if (!verificationConfigured())
    return apiJson({ error: "Retest needs server persistence (DATABASE_URL) for the verification store, which is not configured." },
      { status: 503, requestId: rid });
  const ip = clientIp(req); const now = Date.now();
  const recent = (ipHits.get(ip) || []).filter((t) => now - t < 3600_000);
  if (recent.length >= 6)
    return apiJson({ error: "Rate limit: 6 retests/hour per IP." }, { status: 429, requestId: rid });
  if (!isValidScanId(body.reportId || "") || typeof body.findingId !== "string")
    return apiJson({ error: "reportId and findingId are required." }, { status: 400, requestId: rid });
  const original = await getTier2Scan(body.reportId);
  if (!original)
    return apiJson({ error: "Tier 2 report not found (retest needs a persisted report)." },
      { status: 404, requestId: rid });
  const finding = (original.findings || []).find((f) => f.id === body.findingId);
  if (!finding)
    return apiJson({ error: "Finding not found in that report." }, { status: 404, requestId: rid });
  const type = retestTypeFor(finding.checkId);
  if (!type)
    return apiJson({ error: `No single-check retest mapping for ${finding.checkId}; re-run Tier 2 manually.`,
      verdict: { state: "inconclusive", reason: "Unmapped checkId." } },
      { status: 422, requestId: rid });
  const host = original.target.host;
  let verification = null;
  try {
    const row = await latestVerification(host);
    if (row) verification = { host: row.host, status: effectiveStatus(row), expiresAt: row.expires_at };
  } catch (e) {
    console.error("retest scope lookup failed:", e?.name || "Error");
    return apiJson({ error: "Scope storage unavailable; retest stays denied." },
      { status: 502, requestId: rid });
  }
  const startUrl = original.target.startUrl;
  const decision = decideScope(startUrl, verification);
  if (!decision.allowed)
    return apiJson({ error: "Retest denied by scope gate (host must still be ownership-verified).",
      reasons: decision.reasons,
      verdict: { state: "inconclusive", reason: "Scope denied at retest time." } },
      { status: 403, requestId: rid });
  const authA = parseAuthHeaders(body.authA);
  const authB = parseAuthHeaders(body.authB);
  if (!authA.ok || !authB.ok)
    return apiJson({ error: "Invalid test-account auth headers." }, { status: 400, requestId: rid });
  recent.push(now); ipHits.set(ip, recent);

  const store = dbFixVerifyStore();
  const svc = store ? createFixVerifyService({ store }) : null;
  const meta = { checkId: finding.checkId, host };
  if (svc) {
    const cur = await svc.getState(body.reportId, body.findingId);
    if (cur.state !== "verification-pending")
      await svc.beginVerification(body.reportId, body.findingId, meta)
        .catch(() => null);
  }
  // Enable exactly the mapped opt-in (engine retest filter also
  // restricts candidates); caller-supplied configs pass through and
  // are validated by the engine. Values memory-only.
  const checks = { ...(body.checks || {}), [type]: true,
    ...(type === "authzMatrix" ? { authzMatrix: true } : {}) };
  let report = null, error = null;
  try {
    report = await runTier2(startUrl, {
      verification, auditFn: audit, planner: "baseline",
      authA: authA.headers, authB: authB.headers, checks,
      idorObjects: Array.isArray(body.idorObjects) ? body.idorObjects.slice(0, 10) : [],
      seeds: Array.isArray(body.seeds) ? body.seeds.slice(0, 50) : [],
      graphqlUrl: body.graphqlUrl, corsUrl: body.corsUrl,
      rateLimitUrl: body.rateLimitUrl, storedXss: body.storedXss,
      logoutUrl: body.logoutUrl, protectedUrl: body.protectedUrl,
      authFlow: body.authFlow, workflow: body.workflow, race: body.race,
      graphqlDeep: body.graphqlDeep, upload: body.upload, ssti: body.ssti,
      xxe: body.xxe, cache: body.cache, websocket: body.websocket,
      retest: { checkId: finding.checkId },
    });
  } catch (e) {
    error = e.status === 403 ? "scope-denied" : "retest-run-failed";
  }
  let probeStatus = null;
  if (report) {
    await saveTier2Scan(report);
    const findingPath = (() => { try { return new URL(finding.url).pathname; } catch { return null; } })();
    const hit = (report.replay?.entries || [])
      .find((e) => e.request.path === findingPath && [404, 410].includes(e.response.status));
    if (hit) probeStatus = hit.response.status;
  }
  const verdict = decideFixState({ original: finding, retestReport: report, probeStatus, error });
  let fixState = null;
  if (svc) {
    const recorded = await svc.recordVerdict(body.reportId, body.findingId, verdict, meta)
      .catch(() => null);
    fixState = recorded?.record || null;
  }
  return apiJson({
    verdict, retestReportId: report?.id || null,
    requestsUsed: report?.requestsUsed ?? 0,
    fixState,
    ...(svc ? {} : { persistenceNote: "Fix state not persisted (DATABASE_URL not configured); verdict shown only." }),
  }, { requestId: rid });
}
