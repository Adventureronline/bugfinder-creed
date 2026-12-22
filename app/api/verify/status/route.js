import { validateVerifyHost } from "../../../../lib/scope.js";
import { verificationStatus } from "../../../../lib/verify.js";
export const runtime = "nodejs";
export async function GET(req) {
  const host = new URL(req.url).searchParams.get("host") || "";
  const v = validateVerifyHost(host);
  if (!v.ok) return Response.json({ error: v.error }, { status: 400 });
  const r = await verificationStatus(v.host);
  if (!r.ok) return Response.json({ error: r.error }, { status: r.status || 502 });
  return Response.json(r);
}
