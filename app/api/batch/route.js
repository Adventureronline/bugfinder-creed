import { runTier1Scan } from "../../../lib/scan.js";
import { saveScan } from "../../../lib/store.js";
import { requireApiKey, runBatch, MAX_BATCH_URLS } from "../../../lib/developer-api.js";
import { apiJson, requestId } from "../../../lib/api-helpers.js";
export const runtime = "nodejs";
export const maxDuration = 300;
// Batch Tier 1 (Phase 3C): API key required, up to 20 URLs scanned
// sequentially, one quota unit per scanned URL. Partial failures are
// listed per URL; the batch as a whole only fails on auth/input.
export async function POST(req) {
  const rid = requestId(req);
  const gate = await requireApiKey(req, { requestId: rid });
  if (!gate.ok) return gate.response;
  let body; try { body = await req.json(); } catch {
    return apiJson({ error: "Invalid JSON." }, { status: 400, requestId: rid, rateLimit: gate.auth.rateLimit });
  }
  const r = await runBatch(body?.urls, {
    scanFn: runTier1Scan,
    saveFn: saveScan,
    consumeFn: () => gate.service.consumeQuota(gate.auth.keyRow),
  });
  if (!r.ok)
    return apiJson({ error: r.error, maxUrls: MAX_BATCH_URLS },
      { status: r.status || 400, requestId: rid, rateLimit: gate.auth.rateLimit });
  const { ok, rateLimit, ...payload } = r;
  return apiJson(payload, { requestId: rid, rateLimit: rateLimit || gate.auth.rateLimit });
}
