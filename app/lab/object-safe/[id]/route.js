import { LAB_HEADERS } from "../../../../lib/lab.js";
export const dynamic = "force-dynamic";
// FIXED twin (Phase 2B): owner-only — x-lab-user must own the object
// id (1=alice, 2=bob) or the response is 403. Fake data only.
const OWNERS = { 1: "alice", 2: "bob" };
export async function GET(req, { params }) {
  const user = req.headers.get("x-lab-user");
  if (!user)
    return Response.json({ error: "unauthenticated (lab fixture)" },
      { status: 401, headers: { ...LAB_HEADERS, "content-type": "application/json" } });
  const { id } = await params;
  if (OWNERS[id] !== user)
    return Response.json({ error: "forbidden (lab fixture: not your object)" },
      { status: 403, headers: { ...LAB_HEADERS, "content-type": "application/json" } });
  return Response.json({
    id, owner: user, kind: "lab-note",
    title: `Fake lab note ${id}`, body: "Fake private lab content for IDOR differential proof.",
  }, { headers: { ...LAB_HEADERS, "content-type": "application/json" } });
}
