import { LAB_HEADERS } from "../../../../lib/lab.js";
export const dynamic = "force-dynamic";
// FIXED twin (Phase 3B): wrong-type id -> clean 400; OPTIONS
// advertises only safe methods.
const JSON_HEADERS = { ...LAB_HEADERS, "content-type": "application/json" };
export function GET(req) {
  const id = new URL(req.url).searchParams.get("id") || "1";
  if (!/^\d+$/.test(id))
    return Response.json({ error: "id must be an integer" },
      { status: 400, headers: JSON_HEADERS });
  return Response.json({ id: Number(id), name: "Fake lab widget" }, { headers: JSON_HEADERS });
}
export function OPTIONS() {
  return new Response(null, { status: 204,
    headers: { ...LAB_HEADERS, allow: "GET, HEAD, OPTIONS" } });
}
export function HEAD() {
  return new Response(null, { status: 200, headers: JSON_HEADERS });
}
