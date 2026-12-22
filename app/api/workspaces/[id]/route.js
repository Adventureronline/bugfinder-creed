import { workspaceService } from "../../../../lib/workspaces.js";
import { apiJson, requestId, bearerToken } from "../../../../lib/api-helpers.js";
export const runtime = "nodejs";
// Workspace dashboard payload: workspace, your member record + role
// permissions, members, shared items (with joined report summaries)
// and the activity log. Auth: Authorization: Bearer bfc_ws_… (or
// x-workspace-token). Unknown workspace / wrong / revoked token all
// return the identical 403 — no oracle.
export async function GET(req, { params }) {
  const rid = requestId(req);
  const { id } = await params;
  const token = bearerToken(req) || req.headers.get("x-workspace-token");
  const r = await workspaceService().getWorkspace(id, token);
  if (!r.ok) return apiJson({ error: r.error }, { status: r.status || 502, requestId: rid });
  const { ok, ...payload } = r;
  return apiJson(payload, { requestId: rid });
}
