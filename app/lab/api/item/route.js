import { LAB_HEADERS } from "../../../../lib/lab.js";
export const dynamic = "force-dynamic";
// VULNERABLE twin (Phase 3B): API type confusion (non-integer id ->
// 500 stack-ish error) and OPTIONS advertising PUT/DELETE/TRACE.
// Fake data only; those methods are not actually implemented.
const JSON_HEADERS = { ...LAB_HEADERS, "content-type": "application/json" };
export function GET(req) {
  const id = new URL(req.url).searchParams.get("id") || "1";
  if (!/^\d+$/.test(id))
    return Response.json(
      { error: `TypeError: cannot read properties of undefined (id=${id}) at ItemHandler.run (item.js:42:13)` },
      { status: 500, headers: JSON_HEADERS });
  return Response.json({ id: Number(id), name: "Fake lab widget" }, { headers: JSON_HEADERS });
}
export function OPTIONS() {
  return new Response(null, { status: 204,
    headers: { ...LAB_HEADERS, allow: "GET, HEAD, OPTIONS, PUT, DELETE, TRACE" } });
}
export function HEAD() {
  return new Response(null, { status: 200, headers: JSON_HEADERS });
}
