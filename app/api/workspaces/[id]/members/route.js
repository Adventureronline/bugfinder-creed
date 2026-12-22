import { workspaceService } from "../../../../../lib/workspaces.js";
import { apiJson, requestId, bearerToken } from "../../../../../lib/api-helpers.js";
export const runtime = "nodejs";
// Invite a member (owner only): mints a role token shown exactly
// once. No email is sent — the owner shares the token themselves.
export async function POST(req, { params }) {
  const rid = requestId(req);
  const { id } = await params;
  let body; try { body = await req.json(); } catch { return apiJson({ error: "Invalid JSON." }, { status: 400, requestId: rid }); }
  const token = bearerToken(req) || req.headers.get("x-workspace-token");
  const r = await workspaceService().inviteMember(id, token,
    { role: body?.role, label: body?.label }, { requestId: rid });
  if (!r.ok) return apiJson({ error: r.error, ...(r.role ? { role: r.role } : {}) }, { status: r.status || 502, requestId: rid });
  const { ok, status, ...payload } = r;
  return apiJson(payload, { status: status || 201, requestId: rid });
}
