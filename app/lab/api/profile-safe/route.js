import { LAB_HEADERS } from "../../../../lib/lab.js";
export const dynamic = "force-dynamic";
// FIXED twin (Phase 3B): allowlisted fields only; unknown fields
// (including the harmless bfc_probe) are stripped.
const JSON_HEADERS = { ...LAB_HEADERS, "content-type": "application/json" };
export async function POST(req) {
  const body = await req.json().catch(() => ({}));
  const clean = { id: 1, name: typeof body.name === "string" ? body.name.slice(0, 50) : "Fake Lab User" };
  return Response.json(clean, { status: 200, headers: JSON_HEADERS });
}
