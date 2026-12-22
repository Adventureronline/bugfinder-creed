import { workspaceService } from "../../../../../../lib/workspaces.js";
import { apiJson, requestId, bearerToken } from "../../../../../../lib/api-helpers.js";
export const runtime = "nodejs";
// Revoke a member (owner only): their token stops working
// immediately. The last active owner cannot be revoked.
export async function DELETE(req, { params }) {
  const rid = requestId(req);
  const { id, memberId } = await params;
  const token = bearerToken(req) || req.headers.get("x-workspace-token");
  const r = await workspaceService().revokeMember(id, token, memberId, { requestId: rid });
  if (!r.ok) return apiJson({ error: r.error, ...(r.role ? { role: r.role } : {}) }, { status: r.status || 502, requestId: rid });
  const { ok, ...payload } = r;
  return apiJson(payload, { requestId: rid });
}
