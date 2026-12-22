import { getScan, isValidScanId } from "../../../../../lib/store.js";
import { requireApiKey, summarizeScanResult } from "../../../../../lib/developer-api.js";
import { apiJson, requestId } from "../../../../../lib/api-helpers.js";
export const runtime = "nodejs";
// Fetch a persisted Tier 1 report by id (API-key auth; reading does
// not consume scan quota). Private-by-link ids, no listing endpoint.
export async function GET(req, { params }) {
  const rid = requestId(req);
  const gate = await requireApiKey(req, { requestId: rid });
  if (!gate.ok) return gate.response;
  const { id } = await params;
  if (!isValidScanId(id))
    return apiJson({ error: "Invalid scan id." }, { status: 400, requestId: rid, rateLimit: gate.auth.rateLimit });
  const report = await getScan(id);
  if (!report)
    return apiJson({ error: "Scan not found (only persisted reports are fetchable)." },
      { status: 404, requestId: rid, rateLimit: gate.auth.rateLimit });
  return apiJson({
    ...report,
    summary: summarizeScanResult(report, { reportPath: `/scan/${report.id}` }),
  }, { requestId: rid, rateLimit: gate.auth.rateLimit });
}
