import { workspaceService } from "../../../../../../lib/workspaces.js";
import { apiJson, requestId, bearerToken } from "../../../../../../lib/api-helpers.js";
export const runtime = "nodejs";
// Remove a shared item (member or owner). The underlying report is
// untouched — only the workspace reference goes away.
export async function DELETE(req, { params }) {
  const rid = requestId(req);
  const { id, itemId } = await params;
  const token = bearerToken(req) || req.headers.get("x-workspace-token");
  const r = await workspaceService().removeItem(id, token, itemId, { requestId: rid });
  if (!r.ok) return apiJson({ error: r.error, ...(r.role ? { role: r.role } : {}) }, { status: r.status || 502, requestId: rid });
  const { ok, ...payload } = r;
  return apiJson(payload, { requestId: rid });
}
