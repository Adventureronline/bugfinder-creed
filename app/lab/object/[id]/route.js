import { LAB_HEADERS } from "../../../../lib/lab.js";
export const dynamic = "force-dynamic";
// VULNERABLE twin (Phase 2B): fake object endpoint with NO ownership
// check — any x-lab-user value (alice/bob) can read any object id.
// Fake data only. Unauthenticated requests get 401 so the IDOR
// differential can distinguish public objects from auth bypass.
const OWNERS = { 1: "alice", 2: "bob" };
export async function GET(req, { params }) {
  const user = req.headers.get("x-lab-user");
  if (!user)
    return Response.json({ error: "unauthenticated (lab fixture)" },
      { status: 401, headers: { ...LAB_HEADERS, "content-type": "application/json" } });
  const { id } = await params;
  return Response.json({
    id, owner: OWNERS[id] || "alice", kind: "lab-note",
    title: `Fake lab note ${id}`, body: "Fake private lab content for IDOR differential proof.",
  }, { headers: { ...LAB_HEADERS, "content-type": "application/json" } });
}
