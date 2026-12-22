import { getTier2Scan, isValidScanId } from "../../../../lib/store.js";
import { apiJson, requestId } from "../../../../lib/api-helpers.js";
import { createFixVerifyService, dbFixVerifyStore } from "../../../../lib/fix-verify.js";
export const runtime = "nodejs";
// Phase 7A fix-verification state: GET ?reportId&findingId reads
// state (default open); POST {reportId, findingId, action:"claim"}
// marks fix-claimed. Verdict transitions happen only via retest.
// Report id is the unguessable capability, same as report viewing.
function service() {
  const store = dbFixVerifyStore();
  return store ? createFixVerifyService({ store }) : null;
}
export async function GET(req) {
  const rid = requestId(req);
  const url = new URL(req.url);
  const reportId = url.searchParams.get("reportId") || "";
  const findingId = url.searchParams.get("findingId") || "";
  if (!isValidScanId(reportId) || !findingId)
    return apiJson({ error: "reportId and findingId are required." }, { status: 400, requestId: rid });
  const svc = service();
  if (!svc)
    return apiJson({ error: "Fix-verification storage not configured (DATABASE_URL).", state: "open" },
      { status: 503, requestId: rid });
  return apiJson(await svc.getState(reportId, findingId), { requestId: rid });
}
export async function POST(req) {
  const rid = requestId(req);
  let body; try { body = await req.json(); }
  catch { return apiJson({ error: "Invalid JSON." }, { status: 400, requestId: rid }); }
  if (!isValidScanId(body.reportId || "") || typeof body.findingId !== "string")
    return apiJson({ error: "reportId and findingId are required." }, { status: 400, requestId: rid });
  if (body.action !== "claim")
    return apiJson({ error: "Only action \"claim\" is supported here; verdicts come from /api/tier2/retest." },
      { status: 400, requestId: rid });
  const report = await getTier2Scan(body.reportId);
  const finding = (report?.findings || []).find((f) => f.id === body.findingId);
  if (!finding)
    return apiJson({ error: "Finding not found in that report." }, { status: 404, requestId: rid });
  const svc = service();
  if (!svc)
    return apiJson({ error: "Fix-verification storage not configured (DATABASE_URL)." },
      { status: 503, requestId: rid });
  const result = await svc.claimFix(body.reportId, body.findingId,
    { checkId: finding.checkId, host: report.target.host });
  if (!result.ok) return apiJson({ error: result.error }, { status: 409, requestId: rid });
  return apiJson(result.record, { requestId: rid });
}
