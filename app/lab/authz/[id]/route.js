import { LAB_HEADERS } from "../../../../lib/lab.js";
import { labAuthzObject } from "../../../../lib/lab-authz.js";
export const dynamic = "force-dynamic";
// VULNERABLE twin (Phase 7A): any identity — including
// unauthenticated — reads any fake object. Authorization matrix
// should flag horizontal + vertical probable.
export async function GET(_req, { params }) {
  const { id } = await params;
  const obj = labAuthzObject(id);
  if (!obj) return Response.json({ error: "not found" }, { status: 404, headers: LAB_HEADERS });
  return Response.json(obj, { headers: LAB_HEADERS });
}
