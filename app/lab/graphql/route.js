import { LAB_HEADERS } from "../../../lib/lab.js";
export const dynamic = "force-dynamic";
// VULNERABLE twin (Phase 2B): fake GraphQL endpoint with introspection
// enabled — returns a small fake schema for __schema queries. No real
// data, no mutations exist.
export async function POST(req) {
  const text = await req.text().catch(() => "");
  if (text.includes("__schema"))
    return Response.json({ data: { __schema: {
      queryType: { name: "Query" }, mutationType: { name: "Mutation" },
      types: [{ name: "Query" }, { name: "Mutation" }, { name: "LabNote" }, { name: "LabUser" }],
    } } }, { headers: { ...LAB_HEADERS, "content-type": "application/json" } });
  return Response.json({ data: { lab: "fake" } },
    { headers: { ...LAB_HEADERS, "content-type": "application/json" } });
}
