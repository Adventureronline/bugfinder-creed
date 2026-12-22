import { workspaceService } from "../../../lib/workspaces.js";
import { apiJson, requestId, clientIp } from "../../../lib/api-helpers.js";
export const runtime = "nodejs";
export const maxDuration = 30;
// Create a team workspace (Phase 4C). Token-based, no accounts: the
// response carries the owner token exactly once; only its hash is
// stored. Creation capped per IP/day like API keys/monitors.
export async function POST(req) {
  const rid = requestId(req);
  let body; try { body = await req.json(); } catch { return apiJson({ error: "Invalid JSON." }, { status: 400, requestId: rid }); }
  const r = await workspaceService().createWorkspace(
    { name: body?.name, ownerLabel: body?.ownerLabel },
    { ip: clientIp(req), requestId: rid });
  if (!r.ok) return apiJson({ error: r.error }, { status: r.status || 502, requestId: rid, rateLimit: r.rateLimit || null });
  const { ok, status, rateLimit, ...payload } = r;
  return apiJson(payload, { status: status || 201, requestId: rid, rateLimit });
}
