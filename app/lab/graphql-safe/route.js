import { LAB_HEADERS } from "../../../lib/lab.js";
export const dynamic = "force-dynamic";
// FIXED twin (Phase 2B): introspection disabled with an explicit
// GraphQL error. Fake endpoint, no real data.
export async function POST() {
  return Response.json(
    { errors: [{ message: "GraphQL introspection has been disabled (lab fixture)." }] },
    { status: 403, headers: { ...LAB_HEADERS, "content-type": "application/json" } });
}
