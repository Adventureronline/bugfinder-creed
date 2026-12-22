import { runTier1Scan } from "../../../../lib/scan.js";
import { saveScan } from "../../../../lib/store.js";
import { validateTargetUrl } from "../../../../lib/policy.js";
import { requireApiKey, summarizeScanResult } from "../../../../lib/developer-api.js";
import { apiJson, requestId } from "../../../../lib/api-helpers.js";
export const runtime = "nodejs";
export const maxDuration = 60;
// Developer API v1 Tier 1 scan (Phase 3C). API-key auth + daily
// quota; same engine, budget and SSRF policy as the web scan.
// Invalid input is rejected before quota is consumed.
export async function POST(req) {
  const rid = requestId(req);
  const gate = await requireApiKey(req, { requestId: rid });
  if (!gate.ok) return gate.response;
  let body; try { body = await req.json(); } catch {
    return apiJson({ error: "Invalid JSON." }, { status: 400, requestId: rid, rateLimit: gate.auth.rateLimit });
  }
  const v = validateTargetUrl(body?.url);
  if (!v.ok)
    return apiJson({ error: v.error }, { status: 400, requestId: rid, rateLimit: gate.auth.rateLimit });
  const quota = await gate.service.consumeQuota(gate.auth.keyRow);
  if (!quota.ok)
    return apiJson({ error: quota.error }, { status: quota.status || 429, requestId: rid, rateLimit: quota.rateLimit || null });
  try {
    const report = await runTier1Scan(v.url.toString());
    const saved = await saveScan(report);
    const persisted = Boolean(saved.persisted);
    return apiJson({
      ...report,
      persisted,
      diff: saved.diff,
      firstRecorded: saved.firstRecorded,
      summary: summarizeScanResult({ ...report, persisted }, {
        reportPath: persisted ? `/scan/${report.id}` : null,
      }),
      ...(persisted ? {} : { persistenceNote: "This report could not be saved server-side; it is returned here only and GET /api/v1/scan/{id} will not find it." }),
    }, { requestId: rid, rateLimit: quota.rateLimit });
  } catch (e) {
    return apiJson({ error: e.message || "Scan failed." },
      { status: e.status || 502, requestId: rid, rateLimit: quota.rateLimit });
  }
}
