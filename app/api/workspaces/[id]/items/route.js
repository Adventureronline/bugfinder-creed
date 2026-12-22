import { workspaceService } from "../../../../../lib/workspaces.js";
import { apiJson, requestId, bearerToken } from "../../../../../lib/api-helpers.js";
export const runtime = "nodejs";
// Shared items: GET lists them with joined report summaries (any
// role); POST attaches an existing persisted scan/tier2/monitor by
// id (member or owner; viewers are read-only).
export async function GET(req, { params }) {
  const rid = requestId(req);
  const { id } = await params;
  const token = bearerToken(req) || req.headers.get("x-workspace-token");
  const r = await workspaceService().listItems(id, token);
  if (!r.ok) return apiJson({ error: r.error }, { status: r.status || 502, requestId: rid });
  const { ok, ...payload } = r;
  return apiJson(payload, { requestId: rid });
}

export async function POST(req, { params }) {
  const rid = requestId(req);
  const { id } = await params;
  let body; try { body = await req.json(); } catch { return apiJson({ error: "Invalid JSON." }, { status: 400, requestId: rid }); }
  const token = bearerToken(req) || req.headers.get("x-workspace-token");
  const r = await workspaceService().addItem(id, token,
    { kind: body?.kind, refId: body?.refId, label: body?.label }, { requestId: rid });
  if (!r.ok) return apiJson(
    { error: r.error, ...(r.role ? { role: r.role } : {}), ...(r.item ? { item: r.item } : {}) },
    { status: r.status || 502, requestId: rid });
  const { ok, status, ...payload } = r;
  return apiJson(payload, { status: status || 201, requestId: rid });
}
