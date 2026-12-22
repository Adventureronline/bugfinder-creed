import { LAB_HEADERS } from "../../../../lib/lab.js";
import { labAuthzObject } from "../../../../lib/lab-authz.js";
export const dynamic = "force-dynamic";
// FIXED twin (Phase 7A): owner-only. Unauthenticated 401,
// cross-account 403, owner 200. Matrix must come back clean.
export async function GET(req, { params }) {
  const { id } = await params;
  const obj = labAuthzObject(id);
  if (!obj) return Response.json({ error: "not found" }, { status: 404, headers: LAB_HEADERS });
  const user = req.headers.get("x-lab-user");
  if (!user) return Response.json({ error: "login required" }, { status: 401, headers: LAB_HEADERS });
  if (user !== obj.owner)
    return Response.json({ error: "forbidden" }, { status: 403, headers: LAB_HEADERS });
  return Response.json(obj, { headers: LAB_HEADERS });
}
