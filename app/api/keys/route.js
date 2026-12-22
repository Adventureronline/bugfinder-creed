import { apiKeyService } from "../../../lib/api-keys.js";
import { requireApiKey, unauthorizedBody, DOCS_PATH } from "../../../lib/developer-api.js";
import { apiJson, requestId, clientIp, bearerToken } from "../../../lib/api-helpers.js";
export const runtime = "nodejs";
export const maxDuration = 30;
// Developer API keys (Phase 3C). POST creates a key (shown once,
// sha256 hash stored; self-serve default quota, capped creations
// per IP/day). GET inspects the presented key + today's usage.
// DELETE revokes the presented key. Docs: /developers.
export async function POST(req) {
  const rid = requestId(req);
  let body = {};
  try { body = await req.json(); } catch { body = {}; }
  const r = await apiKeyService().createKey(
    { label: body?.label }, // ratePerDay deliberately not client-settable
    { ip: clientIp(req), requestId: rid });
  if (!r.ok) return apiJson({ error: r.error, docs: DOCS_PATH }, { status: r.status || 502, requestId: rid, rateLimit: r.rateLimit || null });
  const { ok, status, rateLimit, ...payload } = r;
  return apiJson({ ...payload, docs: DOCS_PATH }, { status: status || 201, requestId: rid, rateLimit });
}

export async function GET(req) {
  const rid = requestId(req);
  const gate = await requireApiKey(req, { requestId: rid });
  if (!gate.ok) return gate.response;
  return apiJson({ key: gate.auth.key, docs: DOCS_PATH },
    { requestId: rid, rateLimit: gate.auth.rateLimit });
}

export async function DELETE(req) {
  const rid = requestId(req);
  let token = bearerToken(req);
  if (!token) {
    try { token = (await req.json())?.apiKey || null; } catch { token = null; }
  }
  const r = await apiKeyService().revokeKey(token, { requestId: rid });
  if (!r.ok) {
    const body = r.status === 401 ? unauthorizedBody() : { error: r.error, docs: DOCS_PATH };
    return apiJson(body, { status: r.status || 502, requestId: rid });
  }
  const { ok, ...payload } = r;
  return apiJson(payload, { requestId: rid });
}
