import { checkVerification } from "../../../../lib/verify.js";
export const runtime = "nodejs";
export const maxDuration = 30;
export async function POST(req) {
  let body; try { body = await req.json(); } catch { return Response.json({ error: "Invalid JSON." }, { status: 400 }); }
  const r = await checkVerification(body.id);
  if (!r.ok) return Response.json({ error: r.error }, { status: r.status || 502 });
  return Response.json(r);
}
