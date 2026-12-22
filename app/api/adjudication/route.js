import { adjudicationService } from "../../../lib/adjudication.js";
import { apiJson, requestId } from "../../../lib/api-helpers.js";
export const runtime = "nodejs";
export const maxDuration = 30;
// Phase 7C adjudication: confirm/reject/downgrade a finding.
// Auth: workspace member token (report shared there) or report token.
export async function POST(req) {
  const rid = requestId(req);
  let body; try { body = await req.json(); } catch { return apiJson({ error: "Invalid JSON." }, { status: 400, requestId: rid }); }
  const r = await adjudicationService().labelFinding(body || {});
  if (!r.ok) return apiJson({ error: r.error }, { status: r.status || 502, requestId: rid });
  const { ok, status, ...payload } = r;
  return apiJson(payload, { status: status || 201, requestId: rid });
}
// Labelled dataset export (redacted snapshots + features).
export async function GET(req) {
  const rid = requestId(req);
  const r = await adjudicationService().exportDataset();
  if (!r.ok) return apiJson({ error: r.error }, { status: r.status || 502, requestId: rid });
  return apiJson(r.dataset, { requestId: rid });
}
