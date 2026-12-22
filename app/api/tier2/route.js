import { runTier2 } from "../../../lib/tier2.js";
import { decideScope } from "../../../lib/scope.js";
import { latestVerification, effectiveStatus, audit, verificationConfigured } from "../../../lib/verify.js";
import { saveTier2Scan } from "../../../lib/store.js";
import { parseAuthHeaders } from "../../../lib/auth-headers.js";
export const runtime = "nodejs";
export const maxDuration = 120;
// Tier 2 active checks: scope gate first, always. Without DATABASE_URL
// there is no verification store, so Tier 2 refuses honestly (503) rather
// than guessing authorization. Rate limits are in-memory per instance:
// 3 runs/hour/IP and a 10-minute per-host cooldown.
const ipHits = new Map();
const hostCooldown = new Map();
export async function POST(req) {
  let body; try { body = await req.json(); } catch { return Response.json({ error: "Invalid JSON." }, { status: 400 }); }
  if (!verificationConfigured())
    return Response.json({ error: "Tier 2 needs server persistence (DATABASE_URL) for the ownership-verification store, which is not configured on this deployment. Tier 1 scanning is unaffected." }, { status: 503 });
  const ip = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "local";
  const now = Date.now();
  const recent = (ipHits.get(ip) || []).filter((t) => now - t < 3600_000);
  if (recent.length >= 3)
    return Response.json({ error: "Rate limit: 3 Tier 2 runs/hour per IP. Try again later." }, { status: 429 });

  const probe = decideScope(body.url, null);
  let verification = null;
  if (probe.host) {
    try {
      const row = await latestVerification(probe.host);
      if (row) verification = { host: row.host, status: effectiveStatus(row), expiresAt: row.expires_at };
    } catch (e) {
      console.error("tier2 scope lookup failed:", e?.name || "Error");
      return Response.json({ error: "Scope storage is unavailable right now; Tier 2 stays denied." }, { status: 502 });
    }
  }
  const decision = decideScope(body.url, verification);
  if (!decision.allowed) {
    await audit(decision.host, "tier2.denied",
      `path=${decision.path || "-"} reasons=${decision.reasons.join(" | ")}`);
    return Response.json(
      { error: "Tier 2 denied by scope gate.", reasons: decision.reasons, host: decision.host },
      { status: 403 });
  }
  const lastRun = hostCooldown.get(decision.host) || 0;
  if (now - lastRun < 600_000)
    return Response.json({ error: `Per-host cooldown: Tier 2 for ${decision.host} ran recently; wait 10 minutes between active runs.` }, { status: 429 });
  recent.push(now); ipHits.set(ip, recent);
  hostCooldown.set(decision.host, now);
  const planner = ["agent", "baseline"].includes(body.planner) ? body.planner : undefined;
  // Phase 2B advanced options. Auth header values are per-request,
  // memory-only: validated here, passed to the engine, and never
  // logged, audited, persisted or echoed (reports carry names only).
  const authA = parseAuthHeaders(body.authA);
  const authB = parseAuthHeaders(body.authB);
  if (!authA.ok || !authB.ok)
    return Response.json({ error: `Invalid test-account auth headers: ${(!authA.ok ? authA : authB).error}` }, { status: 400 });
  const seeds = (Array.isArray(body.seeds) ? body.seeds : []).slice(0, 50)
    .map((seed) => typeof seed === "string"
      ? { url: seed.slice(0, 2048), source: "seed" }
      : { url: String(seed?.url || "").slice(0, 2048), source: String(seed?.source || "seed").slice(0, 20) })
    .filter((seed) => seed.url);
  const checks = {
    idor: body.checks?.idor === true,
    graphql: body.checks?.graphql === true,
    corsDeep: body.checks?.corsDeep === true,
    rateLimit: body.checks?.rateLimit === true, // opt-in only
  };
  const idorObjects = (Array.isArray(body.idorObjects) ? body.idorObjects : []).slice(0, 10)
    .map((pair) => ({ aUrl: String(pair?.aUrl || "").slice(0, 2048), bUrl: String(pair?.bUrl || "").slice(0, 2048) }));
  const pathOpt = (v) => typeof v === "string" && v ? v.slice(0, 2048) : undefined;
  try {
    const report = await runTier2(body.url, {
      verification, auditFn: audit, planner, seeds,
      authA: authA.headers, authB: authB.headers, checks, idorObjects,
      graphqlUrl: pathOpt(body.graphqlUrl), corsUrl: pathOpt(body.corsUrl),
      rateLimitUrl: pathOpt(body.rateLimitUrl),
    });
    const saved = await saveTier2Scan(report);
    return Response.json({
      ...report,
      persisted: saved.persisted,
      ...(saved.persisted ? {} : { persistenceNote: "This Tier 2 report could not be saved server-side; it is shown here only." }),
    });
  } catch (e) {
    if (e.status === 400)
      return Response.json({ error: e.message }, { status: 400 });
    if (e.status === 403)
      return Response.json({ error: e.message, reasons: e.reasons || [] }, { status: 403 });
    console.error("tier2 run failed:", e?.name || "Error");
    return Response.json({ error: "Tier 2 run failed. Try again in a moment." }, { status: 502 });
  }
}
