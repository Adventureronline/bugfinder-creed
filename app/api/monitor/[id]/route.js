import { monitorService } from "../../../../lib/monitors.js";
import { apiJson, requestId, bearerToken } from "../../../../lib/api-helpers.js";
export const runtime = "nodejs";
// Status is read-only by unguessable id (no token, no webhook URL).
// Delete requires the manage token (Authorization: Bearer or
// x-monitor-token header) — never a query string, which would leak
// into logs.
export async function GET(req, { params }) {
  const rid = requestId(req);
  const { id } = await params;
  const r = await monitorService().getMonitorStatus(id);
  if (!r.ok) return apiJson({ error: r.error }, { status: r.status || 502, requestId: rid });
  return apiJson(r.monitor, { requestId: rid });
}
export async function DELETE(req, { params }) {
  const rid = requestId(req);
  const { id } = await params;
  const token = bearerToken(req) || req.headers.get("x-monitor-token");
  const r = await monitorService().deleteMonitor(id, { token }, { requestId: rid });
  if (!r.ok) return apiJson({ error: r.error }, { status: r.status || 502, requestId: rid });
  return apiJson({ id: r.id, host: r.host, deleted: true }, { requestId: rid });
}
