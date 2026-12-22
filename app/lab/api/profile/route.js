import { LAB_HEADERS } from "../../../../lib/lab.js";
export const dynamic = "force-dynamic";
// VULNERABLE twin (Phase 3B): mass assignment — request JSON fields
// are bound wholesale and echoed back, including unknown fields.
const JSON_HEADERS = { ...LAB_HEADERS, "content-type": "application/json" };
export async function POST(req) {
  const body = await req.json().catch(() => ({}));
  return Response.json({ id: 1, name: "Fake Lab User", ...body },
    { status: 200, headers: JSON_HEADERS });
}
